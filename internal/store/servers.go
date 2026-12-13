package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// Server is a managed VPS target and its frps deployment parameters.
type Server struct {
	ID                int64
	Name              string
	Host              string
	SSHPort           int
	SSHUser           string
	AuthKind          string // agent | key_path | key_blob
	KeyRef            string
	HostKey           string // pinned SSH host public key (TOFU)
	Project           string
	RemoteBase        string
	Domain            string
	BindPort          int
	DashboardPort     int
	VhostHTTPPort     int
	FpmuPort          int
	NatPortStart      int
	NatPortEnd        int
	MaxPortsPerClient int
	// Optional extras (frps.ini). Zero/false = omitted.
	BindUDPPort           int
	VhostHTTPSPort        int
	TCPMux                bool
	TCPMuxHTTPConnectPort int
	DashUser              string
	DashPassword          string
	CertEmail             string
	CFToken               string // per-server Cloudflare token (sealed at rest); "" = use global
	Domain2               string // optional secondary domain on the same frps instance
	CFToken2              string // Cloudflare token for domain2's zone (sealed at rest)
	FrpsVersion           string
	Status                string
	LastDeployedAt        int64
	CreatedAt             int64
}

// RemotePath returns the deploy directory, e.g. /root/inut-jsc/frps.
func (s Server) RemotePath() string { return s.RemoteBase + "/" + s.Project }

const serverCols = `id, name, host, ssh_port, ssh_user, auth_kind, key_ref, host_key,
	project, remote_base, domain, bind_port, dashboard_port, vhost_http_port, fpmu_port,
	dash_user, dash_password, cert_email, frps_version, status, last_deployed_at, created_at,
	bind_udp_port, vhost_https_port, tcp_mux, tcpmux_httpconnect_port, cf_token,
	domain2, cf_token2, nat_port_start, nat_port_end, max_ports_per_client`

func scanServer(row interface{ Scan(...any) error }) (Server, error) {
	var s Server
	var tcpMux int
	err := row.Scan(&s.ID, &s.Name, &s.Host, &s.SSHPort, &s.SSHUser, &s.AuthKind, &s.KeyRef,
		&s.HostKey, &s.Project, &s.RemoteBase, &s.Domain, &s.BindPort, &s.DashboardPort,
		&s.VhostHTTPPort, &s.FpmuPort, &s.DashUser, &s.DashPassword, &s.CertEmail,
		&s.FrpsVersion, &s.Status, &s.LastDeployedAt, &s.CreatedAt,
		&s.BindUDPPort, &s.VhostHTTPSPort, &tcpMux, &s.TCPMuxHTTPConnectPort, &s.CFToken,
		&s.Domain2, &s.CFToken2, &s.NatPortStart, &s.NatPortEnd, &s.MaxPortsPerClient)
	s.TCPMux = tcpMux != 0
	return s, err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (st *Store) sealServerSecrets(s Server) (dashPw, cfTok, cfTok2 string, err error) {
	if dashPw, err = st.sealStr(s.DashPassword, "servers.dash_password"); err != nil {
		return "", "", "", err
	}
	if cfTok, err = st.sealStr(s.CFToken, "servers.cf_token"); err != nil {
		return "", "", "", err
	}
	if cfTok2, err = st.sealStr(s.CFToken2, "servers.cf_token2"); err != nil {
		return "", "", "", err
	}
	return dashPw, cfTok, cfTok2, nil
}

func (st *Store) openServerSecrets(s *Server) error {
	var err error
	if s.DashPassword, err = st.openStr(s.DashPassword, "servers.dash_password"); err != nil {
		return err
	}
	if s.CFToken, err = st.openStr(s.CFToken, "servers.cf_token"); err != nil {
		return err
	}
	if s.CFToken2, err = st.openStr(s.CFToken2, "servers.cf_token2"); err != nil {
		return err
	}
	return nil
}

// CreateServer inserts a server and returns it with ID/CreatedAt populated.
func (st *Store) CreateServer(s Server) (Server, error) {
	if s.CreatedAt == 0 {
		s.CreatedAt = time.Now().Unix()
	}
	if s.Status == "" {
		s.Status = "unprovisioned"
	}
	if s.NatPortStart == 0 {
		s.NatPortStart = 10000
	}
	if s.NatPortEnd == 0 {
		s.NatPortEnd = 60000
	}
	if s.MaxPortsPerClient == 0 {
		s.MaxPortsPerClient = 50
	}
	dashPw, cfTok, cfTok2, err := st.sealServerSecrets(s)
	if err != nil {
		return Server{}, err
	}
	res, err := st.db.Exec(`INSERT INTO servers
		(name, host, ssh_port, ssh_user, auth_kind, key_ref, host_key, project, remote_base,
		 domain, bind_port, dashboard_port, vhost_http_port, fpmu_port, dash_user, dash_password,
		 cert_email, frps_version, status, last_deployed_at, created_at,
		 bind_udp_port, vhost_https_port, tcp_mux, tcpmux_httpconnect_port, cf_token,
		 domain2, cf_token2, nat_port_start, nat_port_end, max_ports_per_client)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		s.Name, s.Host, s.SSHPort, s.SSHUser, s.AuthKind, s.KeyRef, s.HostKey, s.Project, s.RemoteBase,
		s.Domain, s.BindPort, s.DashboardPort, s.VhostHTTPPort, s.FpmuPort, s.DashUser, dashPw,
		s.CertEmail, s.FrpsVersion, s.Status, s.LastDeployedAt, s.CreatedAt,
		s.BindUDPPort, s.VhostHTTPSPort, b2i(s.TCPMux), s.TCPMuxHTTPConnectPort, cfTok,
		s.Domain2, cfTok2, s.NatPortStart, s.NatPortEnd, s.MaxPortsPerClient)
	if err != nil {
		return Server{}, fmt.Errorf("insert server: %w", err)
	}
	s.ID, _ = res.LastInsertId()
	return s, nil
}

// GetServer fetches one server by id.
func (st *Store) GetServer(id int64) (Server, error) {
	row := st.db.QueryRow(`SELECT `+serverCols+` FROM servers WHERE id = ?`, id)
	s, err := scanServer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, ErrNotFound
	}
	if err != nil {
		return Server{}, err
	}
	if err := st.openServerSecrets(&s); err != nil {
		return Server{}, err
	}
	return s, nil
}

// ListServers returns all servers ordered by name.
func (st *Store) ListServers() ([]Server, error) {
	rows, err := st.db.Query(`SELECT ` + serverCols + ` FROM servers ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Server
	for rows.Next() {
		s, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		if err := st.openServerSecrets(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// UpdateServer overwrites the mutable fields of an existing server.
func (st *Store) UpdateServer(s Server) error {
	dashPw, cfTok, cfTok2, err := st.sealServerSecrets(s)
	if err != nil {
		return err
	}
	res, err := st.db.Exec(`UPDATE servers SET
		name=?, host=?, ssh_port=?, ssh_user=?, auth_kind=?, key_ref=?, host_key=?, project=?,
		remote_base=?, domain=?, bind_port=?, dashboard_port=?, vhost_http_port=?, fpmu_port=?,
		dash_user=?, dash_password=?, cert_email=?, frps_version=?, status=?, last_deployed_at=?,
		bind_udp_port=?, vhost_https_port=?, tcp_mux=?, tcpmux_httpconnect_port=?, cf_token=?,
		domain2=?, cf_token2=?, nat_port_start=?, nat_port_end=?, max_ports_per_client=?
		WHERE id=?`,
		s.Name, s.Host, s.SSHPort, s.SSHUser, s.AuthKind, s.KeyRef, s.HostKey, s.Project,
		s.RemoteBase, s.Domain, s.BindPort, s.DashboardPort, s.VhostHTTPPort, s.FpmuPort,
		s.DashUser, dashPw, s.CertEmail, s.FrpsVersion, s.Status, s.LastDeployedAt,
		s.BindUDPPort, s.VhostHTTPSPort, b2i(s.TCPMux), s.TCPMuxHTTPConnectPort, cfTok,
		s.Domain2, cfTok2, s.NatPortStart, s.NatPortEnd, s.MaxPortsPerClient,
		s.ID)
	if err != nil {
		return fmt.Errorf("update server: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateServerHostKey updates only the pinned SSH host key of a server.
func (st *Store) UpdateServerHostKey(id int64, hostKey string) error {
	res, err := st.db.Exec(`UPDATE servers SET host_key = ? WHERE id = ?`, hostKey, id)
	if err != nil {
		return fmt.Errorf("update server host key: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateServerDashPassword seals and updates only the dashboard password of a server.
func (st *Store) UpdateServerDashPassword(id int64, dashPassword string) error {
	sealed, err := st.sealStr(dashPassword, "servers.dash_password")
	if err != nil {
		return err
	}
	res, err := st.db.Exec(`UPDATE servers SET dash_password = ? WHERE id = ?`, sealed, id)
	if err != nil {
		return fmt.Errorf("update server dash password: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateServerStatus updates only the status column of a server.
func (st *Store) UpdateServerStatus(id int64, status string) error {
	res, err := st.db.Exec(`UPDATE servers SET status = ? WHERE id = ?`, status, id)
	if err != nil {
		return fmt.Errorf("update server status: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateServerDeployResult updates status, frps_version, and last_deployed_at for a server.
func (st *Store) UpdateServerDeployResult(id int64, status, frpsVersion string, deployedAt int64) error {
	res, err := st.db.Exec(`UPDATE servers SET status = ?, frps_version = ?, last_deployed_at = ? WHERE id = ?`,
		status, frpsVersion, deployedAt, id)
	if err != nil {
		return fmt.Errorf("update server deploy result: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteServer removes a server (cascades to its users/certs/events).
func (st *Store) DeleteServer(id int64) error {
	res, err := st.db.Exec(`DELETE FROM servers WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
