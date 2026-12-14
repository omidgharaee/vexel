//go:build windows

package winnet

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"go4.org/netipx"
	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

const (
	rpcCAuthnWinNT           = 10
	fwpmSessionFlagDynamic   = 0x00000001
	fwpActionFlagTerminating = 0x00001000
	fwpActionBlock           = 0x00000001 | fwpActionFlagTerminating
	fwpActionPermit          = 0x00000002 | fwpActionFlagTerminating

	fwpUint8          = 1
	fwpUint16         = 2
	fwpUint32         = 3
	fwpUint64         = 4
	fwpByteBlobType   = 10
	fwpV4AddrMaskType = 0x100
	fwpV6AddrMaskType = 0x101

	fwpMatchEqual = 0
)

var (
	modFWPUClnt                 = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0         = modFWPUClnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0        = modFWPUClnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0   = modFWPUClnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0  = modFWPUClnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0   = modFWPUClnt.NewProc("FwpmTransactionAbort0")
	procFwpmSubLayerAdd0        = modFWPUClnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0          = modFWPUClnt.NewProc("FwpmFilterAdd0")
	procFwpmGetAppIdFromFileNm0 = modFWPUClnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0         = modFWPUClnt.NewProc("FwpmFreeMemory0")

	// Well-known Windows Filtering Platform layer & condition GUIDs (fwpmu.h / fwpmtypes.h).
	guidLayerALEAuthConnectV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	guidLayerALEAuthConnectV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}

	guidCondIPRemoteAddress = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	guidCondIPRemotePort    = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xdd, 0x67, 0x4b}}
	guidCondIPProtocol      = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	guidCondIPLocalIface    = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xe4}}
	guidCondALEAppID        = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}

	// Dedicated Vexel WFP SubLayer GUID.
	guidVexelKillSwitchSubLayer = windows.GUID{Data1: 0x7e8e6e42, Data2: 0x6f94, Data3: 0x4f6b, Data4: [8]byte{0x9e, 0x88, 0x58, 0xe2, 0xf4, 0x1b, 0x3e, 0x92}}
)

type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpByteBlob struct {
	Size uint32
	_    uint32
	Data *byte
}

type fwpmSession0 struct {
	SessionKey           windows.GUID
	DisplayData          fwpmDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessID            uint32
	_                    uint32
	SID                  uintptr
	Username             *uint16
	KernelMode           int32
	_                    uint32
}

type fwpmSubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	_            uint32
	ProviderKey  *windows.GUID
	ProviderData fwpByteBlob
	Weight       uint16
	_            [6]byte
}

type fwpValue0 struct {
	Type  uint32
	_     uint32
	Value uintptr
}

type fwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	_              uint32
	ConditionValue fwpValue0
}

type fwpmAction0 struct {
	Type       uint32
	FilterType windows.GUID
}

type fwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	_                   uint32
	ProviderKey         *windows.GUID
	ProviderData        fwpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              fwpValue0
	NumFilterConditions uint32
	_                   uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	_                   uint32
	RawContext          uint64
	RawContextPad       uint64
	Reserved            *windows.GUID
	FilterID            uint64
	EffectiveWeight     fwpValue0
}

type fwpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

type fwpV6AddrAndMask struct {
	Addr         [16]byte
	PrefixLength uint8
}

type wfpKillSwitchSession struct {
	engine windows.Handle
}

func (s *wfpKillSwitchSession) close() {
	if s == nil || s.engine == 0 {
		return
	}
	_, _, _ = procFwpmEngineClose0.Call(uintptr(s.engine))
	s.engine = 0
}

// enableWFPKillSwitch installs an atomic, dynamic Windows Filtering Platform (WFP) Kill-Switch
// covering BOTH IPv4 and IPv6 across all interfaces. Because FWPM_SESSION_FLAG_DYNAMIC is used,
// the Windows kernel (BFE) automatically removes all filters on process crash or BSOD.
func enableWFPKillSwitch(
	tunLUID uint64,
	directAdapter *domain.NetworkAdapter,
	allowServerIPs []netip.Addr,
	rules []domain.Rule,
	bypassLocal bool,
	ad domain.ActiveDirectoryInfo,
) (*wfpKillSwitchSession, error) {
	sessName, _ := windows.UTF16PtrFromString("Vexel Kill-Switch Session")
	sessDesc, _ := windows.UTF16PtrFromString("Dynamic WFP Kill-Switch preventing IPv4/IPv6 leaks")
	session := fwpmSession0{
		DisplayData: fwpmDisplayData0{Name: sessName, Description: sessDesc},
		Flags:       fwpmSessionFlagDynamic,
	}

	var engine windows.Handle
	ret, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(rpcCAuthnWinNT),
		0,
		uintptr(unsafe.Pointer(&session)),
		uintptr(unsafe.Pointer(&engine)),
	)
	runtime.KeepAlive(sessName)
	runtime.KeepAlive(sessDesc)
	runtime.KeepAlive(&session)
	if ret != 0 || engine == 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0 failed (0x%x)", ret)
	}

	res := &wfpKillSwitchSession{engine: engine}
	commitOK := false
	defer func() {
		if !commitOK {
			res.close()
		}
	}()

	if r, _, _ := procFwpmTransactionBegin0.Call(uintptr(engine), 0); r != 0 {
		return nil, fmt.Errorf("FwpmTransactionBegin0 failed (0x%x)", r)
	}
	defer func() {
		if !commitOK {
			_, _, _ = procFwpmTransactionAbort0.Call(uintptr(engine))
		}
	}()

	slName, _ := windows.UTF16PtrFromString("Vexel Kill-Switch SubLayer")
	subLayer := fwpmSubLayer0{
		SubLayerKey: guidVexelKillSwitchSubLayer,
		DisplayData: fwpmDisplayData0{Name: slName},
		Weight:      0xFFFF,
	}
	if r, _, _ := procFwpmSubLayerAdd0.Call(uintptr(engine), uintptr(unsafe.Pointer(&subLayer)), 0); r != 0 {
		return nil, fmt.Errorf("FwpmSubLayerAdd0 failed (0x%x)", r)
	}
	runtime.KeepAlive(slName)

	// Helper to add a WFP filter in the transaction.
	addFilter := func(name string, layer windows.GUID, actionType uint32, weight uint8, conds []fwpmFilterCondition0) error {
		nPtr, _ := windows.UTF16PtrFromString(name)
		f := fwpmFilter0{
			DisplayData: fwpmDisplayData0{Name: nPtr},
			LayerKey:    layer,
			SubLayerKey: guidVexelKillSwitchSubLayer,
			Weight:      fwpValue0{Type: fwpUint8, Value: uintptr(weight)},
			Action:      fwpmAction0{Type: actionType},
		}
		if len(conds) > 0 {
			f.NumFilterConditions = uint32(len(conds))
			f.FilterCondition = &conds[0]
		}
		var fid uint64
		r, _, _ := procFwpmFilterAdd0.Call(uintptr(engine), uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&fid)))
		runtime.KeepAlive(nPtr)
		runtime.KeepAlive(conds)
		runtime.KeepAlive(&f)
		if r != 0 {
			return fmt.Errorf("FwpmFilterAdd0(%s) failed (0x%x)", name, r)
		}
		return nil
	}

	// 1. Low-weight catch-all BLOCK rules for BOTH IPv4 and IPv6 outbound connections.
	if err := addFilter("Vexel-KS-Block-All-V4", guidLayerALEAuthConnectV4, fwpActionBlock, 1, nil); err != nil {
		return nil, err
	}
	if err := addFilter("Vexel-KS-Block-All-V6", guidLayerALEAuthConnectV6, fwpActionBlock, 1, nil); err != nil {
		return nil, err
	}

	// 2. High-weight PERMIT for Vexel-VPN TUN interface (all tunneled traffic).
	if tunLUID != 0 {
		luidVal := tunLUID
		cond := []fwpmFilterCondition0{{
			FieldKey:       guidCondIPLocalIface,
			MatchType:      fwpMatchEqual,
			ConditionValue: fwpValue0{Type: fwpUint64, Value: uintptr(unsafe.Pointer(&luidVal))},
		}}
		if err := addFilter("Vexel-KS-Permit-TUN-V4", guidLayerALEAuthConnectV4, fwpActionPermit, 15, cond); err != nil {
			return nil, err
		}
		if err := addFilter("Vexel-KS-Permit-TUN-V6", guidLayerALEAuthConnectV6, fwpActionPermit, 15, cond); err != nil {
			return nil, err
		}
		runtime.KeepAlive(&luidVal)
	}

	// 3. High-weight PERMIT for Vexel's own executable(s) so failover health probes and
	//    VPN outbound dials are NEVER blocked by Vexel's own Kill-Switch!
	for _, exePath := range collectVexelExecutablePaths() {
		if appBlob, err := getWFPAppID(exePath); err == nil && appBlob != nil {
			cond := []fwpmFilterCondition0{{
				FieldKey:       guidCondALEAppID,
				MatchType:      fwpMatchEqual,
				ConditionValue: fwpValue0{Type: fwpByteBlobType, Value: uintptr(unsafe.Pointer(appBlob))},
			}}
			_ = addFilter("Vexel-KS-Permit-Self-V4", guidLayerALEAuthConnectV4, fwpActionPermit, 14, cond)
			_ = addFilter("Vexel-KS-Permit-Self-V6", guidLayerALEAuthConnectV6, fwpActionPermit, 14, cond)
			freeWFPAppID(appBlob)
		}
	}

	// 4. High-weight PERMIT for DHCP (UDP 67/68 IPv4 and UDP 546/547 IPv6) so DHCP renewals never drop.
	for _, port := range []uint16{67, 68} {
		cond := []fwpmFilterCondition0{
			{FieldKey: guidCondIPProtocol, MatchType: fwpMatchEqual, ConditionValue: fwpValue0{Type: fwpUint8, Value: 17}},
			{FieldKey: guidCondIPRemotePort, MatchType: fwpMatchEqual, ConditionValue: fwpValue0{Type: fwpUint16, Value: uintptr(port)}},
		}
		_ = addFilter("Vexel-KS-Permit-DHCPv4", guidLayerALEAuthConnectV4, fwpActionPermit, 13, cond)
	}
	for _, port := range []uint16{546, 547} {
		cond := []fwpmFilterCondition0{
			{FieldKey: guidCondIPProtocol, MatchType: fwpMatchEqual, ConditionValue: fwpValue0{Type: fwpUint8, Value: 17}},
			{FieldKey: guidCondIPRemotePort, MatchType: fwpMatchEqual, ConditionValue: fwpValue0{Type: fwpUint16, Value: uintptr(port)}},
		}
		_ = addFilter("Vexel-KS-Permit-DHCPv6", guidLayerALEAuthConnectV6, fwpActionPermit, 13, cond)
	}

	// 5. Permit IPv6 Loopback & Link-Local (never global internet IPv6).
	for _, pStr := range []string{"::1/128", "fe80::/10", "ff02::/16"} {
		p := netip.MustParsePrefix(pStr)
		v6 := fwpV6AddrAndMask{Addr: p.Addr().As16(), PrefixLength: uint8(p.Bits())}
		cond := []fwpmFilterCondition0{{
			FieldKey:       guidCondIPRemoteAddress,
			MatchType:      fwpMatchEqual,
			ConditionValue: fwpValue0{Type: fwpV6AddrMaskType, Value: uintptr(unsafe.Pointer(&v6))},
		}}
		_ = addFilter("Vexel-KS-Permit-Local-V6", guidLayerALEAuthConnectV6, fwpActionPermit, 12, cond)
		runtime.KeepAlive(&v6)
	}

	// 6. Permit coalesced IPv4 exclusions (loopback, LAN if bypassLocal, VPN servers, Direct DNS/AD, Direct rules).
	prefixesV4 := buildCoalescedPermitPrefixesV4(directAdapter, allowServerIPs, rules, bypassLocal, ad)
	for _, p := range prefixesV4 {
		m := p.Masked()
		addrU32 := binary.BigEndian.Uint32(m.Addr().AsSlice())
		var maskU32 uint32
		if m.Bits() > 0 {
			maskU32 = ^uint32(0) << uint(32-m.Bits())
		}
		v4 := fwpV4AddrAndMask{Addr: addrU32, Mask: maskU32}
		cond := []fwpmFilterCondition0{{
			FieldKey:       guidCondIPRemoteAddress,
			MatchType:      fwpMatchEqual,
			ConditionValue: fwpValue0{Type: fwpV4AddrMaskType, Value: uintptr(unsafe.Pointer(&v4))},
		}}
		if err := addFilter("Vexel-KS-Permit-V4", guidLayerALEAuthConnectV4, fwpActionPermit, 10, cond); err != nil {
			return nil, err
		}
		runtime.KeepAlive(&v4)
	}

	if r, _, _ := procFwpmTransactionCommit0.Call(uintptr(engine)); r != 0 {
		return nil, fmt.Errorf("FwpmTransactionCommit0 failed (0x%x)", r)
	}
	commitOK = true
	return res, nil
}

func buildCoalescedPermitPrefixesV4(
	directAdapter *domain.NetworkAdapter,
	allowServerIPs []netip.Addr,
	rules []domain.Rule,
	bypassLocal bool,
	ad domain.ActiveDirectoryInfo,
) []netip.Prefix {
	var b netipx.IPSetBuilder
	for _, cidr := range []string{"127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"} {
		b.AddPrefix(netip.MustParsePrefix(cidr))
	}
	if bypassLocal {
		for _, lan := range domain.LocalLANPrefixes() {
			b.AddPrefix(lan)
		}
	}
	for _, ip := range allowServerIPs {
		if ip.IsValid() && ip.Is4() {
			b.Add(ip)
		}
	}
	if ad.DCAddress != "" {
		if ip, err := netip.ParseAddr(ad.DCAddress); err == nil && ip.Is4() {
			b.Add(ip)
		}
	}
	for _, s := range ad.DNSServers {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
			b.Add(ip)
		}
	}
	if directAdapter != nil {
		for _, s := range directAdapter.DNSServers {
			if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
				b.Add(ip)
			}
		}
		if gw, ok := directAdapter.PrimaryGateway(); ok {
			b.Add(gw)
		}
	}
	for _, r := range rules {
		if !r.Enabled || r.Action != domain.ActionDirect {
			continue
		}
		switch r.TargetKind {
		case domain.TargetCIDR:
			if p, err := netip.ParsePrefix(r.Target); err == nil && p.Addr().Is4() {
				b.AddPrefix(p)
			}
		case domain.TargetIP:
			if ip, err := netip.ParseAddr(r.Target); err == nil && ip.Is4() {
				b.Add(ip)
			}
		case domain.TargetCountry:
			if r.CountryIPs != nil {
				b.AddSet(r.CountryIPs)
			}
		}
	}
	set, err := b.IPSet()
	if err != nil {
		return nil
	}
	return set.Prefixes()
}

func collectVexelExecutablePaths() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(p string) {
		p = filepath.Clean(p)
		if p == "" || p == "." {
			return
		}
		if _, stErr := os.Stat(p); stErr != nil {
			return
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	if self, err := os.Executable(); err == nil {
		add(self)
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		add(filepath.Join(pd, "Vexel", "VexelService.exe"))
	} else {
		add(`C:\ProgramData\Vexel\VexelService.exe`)
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		add(filepath.Join(pf, "Vexel", "Vexel.exe"))
	}
	return out
}

func getWFPAppID(exePath string) (*fwpByteBlob, error) {
	p, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, err
	}
	var blob *fwpByteBlob
	r, _, _ := procFwpmGetAppIdFromFileNm0.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&blob)))
	runtime.KeepAlive(p)
	if r != 0 || blob == nil {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0 failed (0x%x)", r)
	}
	return blob, nil
}

func freeWFPAppID(blob *fwpByteBlob) {
	if blob == nil {
		return
	}
	ptr := blob
	_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&ptr)))
}
