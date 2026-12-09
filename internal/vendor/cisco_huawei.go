package vendor

import (
	"encoding/binary"
	"errors"
	"fmt"

	"layeh.com/radius"
)

const (
	// CiscoVendorID is the IANA enterprise number for Cisco (9).
	CiscoVendorID uint32 = 9
	// CiscoAttrAVPair is vendor type 1 (Cisco-AVPair).
	CiscoAttrAVPair uint8 = 1

	// HuaweiVendorID is the IANA enterprise number for Huawei (2011).
	HuaweiVendorID uint32 = 2011
	// HuaweiAttrInputAvgRate is vendor type 2 (bps).
	HuaweiAttrInputAvgRate uint8 = 2
	// HuaweiAttrOutputAvgRate is vendor type 5 (bps).
	HuaweiAttrOutputAvgRate uint8 = 5
)

// CiscoAdapter encodes Cisco-AVPair rate-limit attributes.
type CiscoAdapter struct{}

func (CiscoAdapter) Name() string { return "cisco" }

func (CiscoAdapter) ApplyRateLimit(resp *radius.Packet, policy RatePolicy) error {
	upKbps, dlKbps := effectiveRates(policy)
	if upKbps <= 0 || dlKbps <= 0 {
		return errors.New("upload and download kbps must be positive")
	}
	inPair := fmt.Sprintf("lcp:interface-config#1=rate-limit input %d %d %d conform-action transmit exceed-action drop",
		upKbps*1000, upKbps*125, upKbps*250)
	outPair := fmt.Sprintf("lcp:interface-config#2=rate-limit output %d %d %d conform-action transmit exceed-action drop",
		dlKbps*1000, dlKbps*125, dlKbps*250)
	if err := AddVSA(resp, CiscoVendorID, CiscoAttrAVPair, []byte(inPair)); err != nil {
		return err
	}
	return AddVSA(resp, CiscoVendorID, CiscoAttrAVPair, []byte(outPair))
}

// HuaweiAdapter encodes Huawei-Input-Average-Rate and Huawei-Output-Average-Rate VSAs.
type HuaweiAdapter struct{}

func (HuaweiAdapter) Name() string { return "huawei" }

func (HuaweiAdapter) ApplyRateLimit(resp *radius.Packet, policy RatePolicy) error {
	upKbps, dlKbps := effectiveRates(policy)
	if upKbps <= 0 || dlKbps <= 0 {
		return errors.New("upload and download kbps must be positive")
	}
	var inBuf [4]byte
	var outBuf [4]byte
	binary.BigEndian.PutUint32(inBuf[:], uint32(upKbps*1000))
	binary.BigEndian.PutUint32(outBuf[:], uint32(dlKbps*1000))
	if err := AddVSA(resp, HuaweiVendorID, HuaweiAttrInputAvgRate, inBuf[:]); err != nil {
		return err
	}
	return AddVSA(resp, HuaweiVendorID, HuaweiAttrOutputAvgRate, outBuf[:])
}

func effectiveRates(p RatePolicy) (int64, int64) {
	if p.WalledGarden {
		return 256, 256
	}
	return p.UploadKbps, p.DownloadKbps
}
