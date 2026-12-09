package domain

import "errors"

var (
	// ErrInvalidTarget indicates an IP, CIDR, or domain target is malformed.
	ErrInvalidTarget = errors.New("invalid target: expected IPv4 address, IPv4 CIDR, or domain name")

	// ErrInvalidAction indicates an unsupported routing action.
	ErrInvalidAction = errors.New("invalid rule action: expected 'tunnel', 'direct', or 'block'")

	// ErrDuplicateRule indicates an identical target rule already exists.
	ErrDuplicateRule = errors.New("a rule for this target already exists")

	// ErrRuleNotFound indicates the requested rule ID does not exist.
	ErrRuleNotFound = errors.New("rule not found")

	// ErrInvalidListenAddr indicates the local proxy bind address/port is invalid.
	ErrInvalidListenAddr = errors.New("invalid listen address: expected host:port such as 127.0.0.1:10908")

	// ErrAdapterUnavailable indicates the chosen outbound interface is unavailable or has no IPv4 address.
	ErrAdapterUnavailable = errors.New("selected outbound network adapter is unavailable")

	// ErrConnectionBlocked indicates a connection was rejected by a block rule.
	ErrConnectionBlocked = errors.New("connection blocked by rule")

	// ErrNotAdmin indicates Transparent Session Mode requires Administrator privileges.
	ErrNotAdmin = errors.New("administrator privileges are required for transparent session mode")

	// ErrBridgeNotFound indicates the requested TCP bridge ID does not exist.
	ErrBridgeNotFound = errors.New("TCP bridge not found")

	// ErrDuplicateBridge indicates another bridge is already bound to the same listen address.
	ErrDuplicateBridge = errors.New("a TCP bridge with this listen address already exists")

	// ErrAppRuleNotFound indicates the requested application rule ID does not exist.
	ErrAppRuleNotFound = errors.New("application rule not found")

	// ErrDuplicateAppRule indicates an identical application rule already exists.
	ErrDuplicateAppRule = errors.New("an application rule for this executable already exists")

	// ErrConfigNotFound indicates the requested proxy config ID does not exist.
	ErrConfigNotFound = errors.New("proxy config not found")

	// ErrSubscriptionNotFound indicates the requested subscription ID does not exist.
	ErrSubscriptionNotFound = errors.New("subscription not found")

	// ErrInvalidConfigURI indicates the provided proxy URI or config payload cannot be parsed.
	ErrInvalidConfigURI = errors.New("invalid proxy config URI or JSON payload")

	// ErrInvalidSubscriptionURL indicates the provided subscription URL is invalid.
	ErrInvalidSubscriptionURL = errors.New("invalid subscription URL: expected http:// or https://")

	// ErrNoHealthyConfig indicates no enabled working/unrestricted config is currently available.
	ErrNoHealthyConfig = errors.New("no healthy unrestricted config is currently available")
)
