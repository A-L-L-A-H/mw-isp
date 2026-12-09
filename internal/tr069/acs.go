package tr069

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/A-L-L-A-H/mw-isp/internal/isp"
	"github.com/A-L-L-A-H/mw-isp/internal/store"
)

// InformHandler handles CWMP/TR-069 Inform requests (SOAP XML or GenieACS JSON) on /tr069/acs.
type InformHandler struct {
	Store *store.Store
}

type cwmpEnvelope struct {
	Body struct {
		Inform struct {
			DeviceId struct {
				OUI          string `xml:"OUI"`
				ProductClass string `xml:"ProductClass"`
				SerialNumber string `xml:"SerialNumber"`
			} `xml:"DeviceId"`
			ParameterList struct {
				Params []struct {
					Name  string `xml:"Name"`
					Value string `xml:"Value"`
				} `xml:"ParameterValueStruct"`
			} `xml:"ParameterList"`
		} `xml:"Inform"`
	} `xml:"Body"`
}

const cwmpInformRespXML = `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soapenv:Header><cwmp:ID soapenv:mustUnderstand="1">1</cwmp:ID></soapenv:Header>
  <soapenv:Body><cwmp:InformResponse><MaxEnvelopes>1</MaxEnvelopes></cwmp:InformResponse></soapenv:Body>
</soapenv:Envelope>`

func (h *InformHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var node store.FttxNode
	isXML := strings.HasPrefix(trimmed, "<")
	if isXML {
		node, err = parseCWMPInformXML(body)
	} else {
		node, err = parseGenieACSJSON(body)
	}
	if err != nil || node.SerialNumber == "" {
		http.Error(w, "invalid TR-069 inform payload", http.StatusBadRequest)
		return
	}
	node.Status = isp.EvaluateOpticalHealth(node.OpticalRxDbm)
	saved, err := h.Store.UpsertFttxNode(r.Context(), node)
	if err != nil {
		http.Error(w, "failed to persist CPE telemetry", http.StatusInternalServerError)
		return
	}

	if isXML {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(cwmpInformRespXML))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(saved)
}

func parseCWMPInformXML(raw []byte) (store.FttxNode, error) {
	var env cwmpEnvelope
	if err := xml.Unmarshal(raw, &env); err != nil {
		return store.FttxNode{}, err
	}
	inf := env.Body.Inform
	node := store.FttxNode{
		SerialNumber: strings.TrimSpace(inf.DeviceId.SerialNumber),
		OUI:          strings.TrimSpace(inf.DeviceId.OUI),
		ProductClass: strings.TrimSpace(inf.DeviceId.ProductClass),
	}
	for _, p := range inf.ParameterList.Params {
		name := strings.ToLower(p.Name)
		val := strings.TrimSpace(p.Value)
		switch {
		case strings.HasSuffix(name, "softwareversion"):
			node.FirmwareVersion = val
		case strings.HasSuffix(name, "externalipaddress"):
			node.WanIP = val
		case strings.HasSuffix(name, "ipinterfaceipaddress"):
			node.LanIP = val
		case strings.Contains(name, "rxpower"):
			if f, err := strconv.ParseFloat(val, 64); err == nil {
				node.OpticalRxDbm = &f
			}
		}
	}
	return node, nil
}

func parseGenieACSJSON(raw []byte) (store.FttxNode, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return store.FttxNode{}, err
	}
	node := store.FttxNode{
		DeviceID:        pickStr(m, "_id", "device_id"),
		SerialNumber:    pickStr(m, "serial_number", "_deviceId._SerialNumber", "InternetGatewayDevice.DeviceInfo.SerialNumber._value"),
		OUI:             pickStr(m, "oui", "_deviceId._OUI", "InternetGatewayDevice.DeviceInfo.ManufacturerOUI._value"),
		ProductClass:    pickStr(m, "product_class", "_deviceId._ProductClass", "InternetGatewayDevice.DeviceInfo.ProductClass._value"),
		FirmwareVersion: pickStr(m, "firmware_version", "InternetGatewayDevice.DeviceInfo.SoftwareVersion._value"),
		LanIP:           pickStr(m, "lan_ip"),
		WanIP:           pickStr(m, "wan_ip"),
		OltName:         pickStr(m, "olt_name"),
		PonPort:         pickStr(m, "pon_port"),
	}
	if v, ok := m["optical_rx_power_dbm"].(float64); ok {
		node.OpticalRxDbm = &v
	} else if v, ok := m["optical_rx_dbm"].(float64); ok {
		node.OpticalRxDbm = &v
	}
	return node, nil
}

func pickStr(m map[string]any, paths ...string) string {
	for _, p := range paths {
		cur := any(m)
		for _, seg := range strings.Split(p, ".") {
			obj, ok := cur.(map[string]any)
			if !ok {
				cur = nil
				break
			}
			cur = obj[seg]
		}
		if s, ok := cur.(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
