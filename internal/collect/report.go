package collect

import "time"

// Report is the full picture of what a server is running. Fields that could not
// be determined are omitted rather than guessed.
type Report struct {
	GeneratedAt   time.Time    `json:"generated_at"`
	Host          Host         `json:"host"`
	Resources     Resources    `json:"resources"`
	Runtimes      Runtimes     `json:"runtimes"`
	Projects      []Project    `json:"projects"`
	Databases     []Database   `json:"databases"`
	DatabaseUsers []DBUser     `json:"database_users"`
	UnusedPools   []PoolRef    `json:"unused_php_pools"`
	Users         []SystemUser `json:"users"`
	SSH           *SSHPolicy   `json:"ssh"`
	Updates       *Updates     `json:"updates"`
}

type Host struct {
	Hostname      string    `json:"hostname"`
	OS            string    `json:"os"`
	Kernel        string    `json:"kernel"`
	UptimeSeconds int64     `json:"uptime_seconds"`
	CPUCores      int       `json:"cpu_cores"`
	Load          []float64 `json:"load"`
	PublicIP      string    `json:"public_ip,omitempty"`
}

type Resources struct {
	MemoryTotal     int64 `json:"memory_total"`
	MemoryAvailable int64 `json:"memory_available"`
	SwapTotal       int64 `json:"swap_total"`
	SwapFree        int64 `json:"swap_free"`
	DiskTotal       int64 `json:"disk_total"`
	DiskUsed        int64 `json:"disk_used"`
	DiskAvailable   int64 `json:"disk_available"`
	DiskPercent     int   `json:"disk_percent"`
}

type Runtimes struct {
	Nginx string   `json:"nginx,omitempty"`
	MySQL string   `json:"mysql,omitempty"`
	Node  string   `json:"node,omitempty"`
	PHP   []string `json:"php"`
}

type Project struct {
	Name          string    `json:"name"`
	PrimaryDomain string    `json:"primary_domain"`
	Domains       []string  `json:"domains"`
	URL           string    `json:"url"`
	Type          string    `json:"type"`
	Path          string    `json:"path,omitempty"`
	DocumentRoot  string    `json:"document_root,omitempty"`
	Owner         string    `json:"owner,omitempty"`
	SizeBytes     *int64    `json:"size_bytes"`
	Runtime       Runtime   `json:"runtime"`
	Database      *Database `json:"database"`
	Service       *Service  `json:"service"`
	TLS           *TLS      `json:"tls"`
	Git           *Git      `json:"git"`
	NginxConfig   string    `json:"nginx_config,omitempty"`
}

type Runtime struct {
	Kind           string     `json:"kind"`
	Version        string     `json:"version,omitempty"`
	Pool           string     `json:"pool,omitempty"`
	Socket         string     `json:"socket,omitempty"`
	User           string     `json:"user,omitempty"`
	ProcessManager string     `json:"process_manager,omitempty"`
	MaxChildren    int        `json:"max_children,omitempty"`
	Service        string     `json:"service,omitempty"`
	Upstream       string     `json:"upstream,omitempty"`
	Port           int        `json:"port,omitempty"`
	Process        string     `json:"process,omitempty"`
	Status         *PoolStats `json:"status,omitempty"`
}

type PoolStats struct {
	ActiveProcesses   int `json:"active_processes"`
	IdleProcesses     int `json:"idle_processes"`
	TotalRequests     int `json:"total_requests"`
	SlowRequests      int `json:"slow_requests"`
	MaxChildrenHit    int `json:"max_children_reached"`
	ListenQueueLength int `json:"listen_queue,omitempty"`
}

type PoolRef struct {
	Pool    string `json:"pool"`
	Version string `json:"version"`
	Service string `json:"service"`
}

type Database struct {
	Engine        string   `json:"engine"`
	Name          string   `json:"name"`
	User          string   `json:"user,omitempty"`
	Host          string   `json:"host,omitempty"`
	Port          string   `json:"port,omitempty"`
	Path          string   `json:"path,omitempty"`
	Tables        int      `json:"tables"`
	SizeMB        float64  `json:"size_mb"`
	Charset       string   `json:"charset,omitempty"`
	Collation     string   `json:"collation,omitempty"`
	ModifiedAt    string   `json:"modified_at,omitempty"`
	TableNames    []string `json:"table_names,omitempty"`
	LargestTables []Table  `json:"largest_tables,omitempty"`
}

type Table struct {
	Name   string  `json:"name"`
	Rows   int64   `json:"rows"`
	SizeMB float64 `json:"size_mb"`
}

type DBUser struct {
	User             string   `json:"user"`
	Host             string   `json:"host"`
	AuthPlugin       string   `json:"auth_plugin"`
	Locked           bool     `json:"locked"`
	PasswordExpired  bool     `json:"password_expired"`
	PasswordChanged  string   `json:"password_changed,omitempty"`
	Databases        []Grant  `json:"databases"`
	GlobalPrivileges []string `json:"global_privileges"`
	SystemAccount    bool     `json:"system_account"`
}

type Grant struct {
	Database   string `json:"database"`
	Level      string `json:"level"`
	Privileges int    `json:"privileges"`
}

type Service struct {
	Unit        string   `json:"unit"`
	State       string   `json:"state"`
	SubState    string   `json:"sub_state"`
	MemoryBytes *int64   `json:"memory_bytes"`
	CPUSeconds  *float64 `json:"cpu_seconds"`
	StartedAt   string   `json:"started_at,omitempty"`
}

type TLS struct {
	Path      string   `json:"path"`
	ExpiresAt string   `json:"expires_at"`
	DaysLeft  int      `json:"days_left"`
	SANs      []string `json:"subject_alt_names,omitempty"`
}

type Git struct {
	Branch      string `json:"branch,omitempty"`
	Commit      string `json:"commit,omitempty"`
	CommittedAt string `json:"committed_at,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Dirty       bool   `json:"dirty"`
}

// SystemUser describes a login account. Password is a state word, never a hash,
// and SSH keys are reduced to fingerprints.
type SystemUser struct {
	Name          string   `json:"name"`
	UID           int      `json:"uid"`
	GID           int      `json:"gid"`
	Comment       string   `json:"comment,omitempty"`
	Home          string   `json:"home"`
	Shell         string   `json:"shell"`
	Groups        []string `json:"groups"`
	Sudo          bool     `json:"sudo"`
	CanLogin      bool     `json:"can_login"`
	System        bool     `json:"system"`
	Password      string   `json:"password"`
	SSHKeys       []SSHKey `json:"ssh_keys"`
	LastLogin     string   `json:"last_login,omitempty"`
	LastLoginFrom string   `json:"last_login_from,omitempty"`
	LastLoginVia  string   `json:"last_login_via,omitempty"`
}

type SSHKey struct {
	Type        string `json:"type,omitempty"`
	Bits        int    `json:"bits,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
}

type SSHPolicy struct {
	Ports           []string `json:"ports"`
	PermitRootLogin string   `json:"permit_root_login"`
	PasswordAuth    bool     `json:"password_authentication"`
	PubkeyAuth      bool     `json:"pubkey_authentication"`
	EmptyPasswords  bool     `json:"permit_empty_passwords"`
	AllowUsers      []string `json:"allow_users"`
	AllowGroups     []string `json:"allow_groups"`
}

type Updates struct {
	Count          int             `json:"count"`
	SecurityCount  int             `json:"security_count"`
	Packages       []PackageUpdate `json:"packages"`
	WouldRemove    []string        `json:"would_remove"`
	HeldBack       bool            `json:"held_back"`
	RebootRequired bool            `json:"reboot_required"`
	RebootReasons  []string        `json:"reboot_reasons"`
	Unattended     bool            `json:"unattended_upgrades"`
	LastChecked    string          `json:"last_checked,omitempty"`
}

type PackageUpdate struct {
	Name     string `json:"name"`
	Current  string `json:"current"`
	Latest   string `json:"latest"`
	Origin   string `json:"origin,omitempty"`
	Security bool   `json:"security"`
}
