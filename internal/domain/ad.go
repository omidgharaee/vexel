package domain

// ActiveDirectoryInfo describes the host's Windows Active Directory domain membership
// and Domain Controller details discovered automatically (read-only).
type ActiveDirectoryInfo struct {
	Joined         bool     `json:"joined"`
	DomainName     string   `json:"domainName,omitempty"`     // DNS domain name (e.g. corp.company.local)
	NetBIOSName    string   `json:"netbiosName,omitempty"`    // Flat domain name (e.g. COMPANY)
	DCName         string   `json:"dcName,omitempty"`         // Domain Controller hostname
	DCAddress      string   `json:"dcAddress,omitempty"`      // Domain Controller IPv4
	DNSServers     []string `json:"dnsServers,omitempty"`     // Candidate internal AD DNS servers
	NRPTActive     bool     `json:"nrptActive"`               // True when temporary AD NRPT session rule is installed
	NRPTNamespaces []string `json:"nrptNamespaces,omitempty"` // Namespaces currently routed via temporary NRPT
}
