package vendor

import (
	"encoding/binary"
	"fmt"
	"strings"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

// RatePolicy defines subscriber bandwidth, burst, and QoS attributes.
type RatePolicy struct {
	UploadKbps       int64
	DownloadKbps     int64
	BurstUploadKbps  int64
	BurstDownloadKbps int64
	ThreshUploadKbps int64
	ThreshDownloadKbps int64
	BurstTimeSec     int64
	Priority         int
	MinUploadKbps    int64
	MinDownloadKbps  int64
	WalledGarden     bool
}

// Adapter encodes vendor-specific RADIUS rate-limit attributes.
type Adapter interface {
	Name() string
	ApplyRateLimit(resp *radius.Packet, policy RatePolicy) error
}

// ForName returns the vendor adapter matching the NAS vendor string.
func ForName(name string) Adapter {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cisco":
		return CiscoAdapter{}
	case "huawei":
		return HuaweiAdapter{}
	default:
		return MikrotikAdapter{}
	}
}

// EncodeVSA builds a standard RFC 2865 Vendor-Specific (26) attribute payload.
func EncodeVSA(vendorID uint32, vendorType uint8, value []byte) (radius.Attribute, error) {
	if len(value) > 245 {
		return nil, fmt.Errorf("vsa value exceeds 245 bytes: %d", len(value))
	}
	buf := make([]byte, 6+len(value))
	binary.BigEndian.PutUint32(buf[0:4], vendorID)
	buf[4] = vendorType
	buf[5] = byte(2 + len(value))
	copy(buf[6:], value)
	return radius.Attribute(buf), nil
}

// DecodeVSA extracts the inner value if attr matches vendorID and vendorType.
func DecodeVSA(attr radius.Attribute, vendorID uint32, vendorType uint8) ([]byte, bool) {
	if len(attr) < 6 {
		return nil, false
	}
	id := binary.BigEndian.Uint32(attr[0:4])
	if id != vendorID || attr[4] != vendorType {
		return nil, false
	}
	vlen := int(attr[5])
	if vlen < 2 || 4+vlen > len(attr) {
		return nil, false
	}
	return attr[6 : 4+vlen], true
}

// AddVSA appends a Vendor-Specific attribute (type 26) to packet p.
func AddVSA(p *radius.Packet, vendorID uint32, vendorType uint8, value []byte) error {
	attr, err := EncodeVSA(vendorID, vendorType, value)
	if err != nil {
		return err
	}
	p.Add(rfc2865.VendorSpecific_Type, attr)
	return nil
}
