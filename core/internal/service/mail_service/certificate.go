package mail_service

import (
	v1 "billionmail-core/api/domains/v1"
	"billionmail-core/internal/consts"
	"billionmail-core/internal/service/acme"
	docker "billionmail-core/internal/service/dockerapi"
	"billionmail-core/internal/service/public"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/text/gregex"
	"github.com/gogf/gf/v2/util/gconv"
)

// Certificate manages SSL certificates for mail services
type Certificate struct {
	mutex             sync.Mutex
	dk                *docker.DockerAPI
	PostfixMainConf   string
	PostfixMasterConf string
	PostfixConfPath   string
	PostfixSNIPath    string
	DovecotSslConf    string
	DovecotConfPath   string
}

// NewCertificate creates a new certificate management service instance
func NewCertificate() *Certificate {
	return &Certificate{
		PostfixMainConf:   public.AbsPath(consts.POSTFIX_MAIN_CONF),
		PostfixMasterConf: public.AbsPath(consts.POSTFIX_MASTER_CONF),
		DovecotSslConf:    public.AbsPath(filepath.Join(consts.DOVECOT_CONF_D_PATH, "10-ssl.conf")),
		DovecotConfPath:   public.AbsPath(consts.DOVECOT_CONF_D_PATH),
		PostfixConfPath:   public.AbsPath(consts.POSTFIX_CONF_PATH),
		PostfixSNIPath:    public.AbsPath(filepath.Join(consts.POSTFIX_CONF_PATH, "vmail_ssl.map")),
	}
}

// 证书文件 0644；私钥只允许 root 读写（postfix、dovecot 都以 root 身份加载私钥）
const (
	certFileMode       os.FileMode = 0644
	privateKeyFileMode os.FileMode = 0600
	configFileMode     os.FileMode = 0644
)

// writeFileWithMode 按指定权限写文件。os.WriteFile 只在新建文件时应用权限（还受 umask 影响），
// 以前用 0755 写下的私钥要先 Chmod 收紧再写入，新内容任何时刻都不会以宽松权限落盘；
// 写完再 Chmod 一次，保证最终权限与 umask 无关。
func writeFileWithMode(path string, data []byte, mode os.FileMode) error {
	if err := os.Chmod(path, mode); err != nil && !os.IsNotExist(err) {
		return err
	}

	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}

	return os.Chmod(path, mode)
}

// dockerApiClient 懒加载 Docker 客户端。创建失败时返回错误：以前直接 panic，
// 会把正在处理的请求或定时任务（自动续签证书）连同 core 进程一起带崩
func (c *Certificate) dockerApiClient() (*docker.DockerAPI, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if c.dk == nil {
		dk, err := docker.NewDockerAPI()
		if err != nil {
			return nil, fmt.Errorf("failed to create docker API: %v", err)
		}
		c.dk = dk
	}

	return c.dk, nil
}

// Close closes the certificate management service
func (c *Certificate) Close() error {
	if c.dk != nil {
		return c.dk.Close()
	}

	return nil
}

// SetSSL configures SSL certificate for mail services
func (c *Certificate) SetSSL(csrPem, keyPem string) error {
	// Validate certificate data
	if err := c.verifyCertificate(csrPem, keyPem); err != nil {
		return err
	}

	// Update Postfix configuration
	if err := c.updatePostfixConfig(csrPem, keyPem); err != nil {
		return err
	}

	// Update Dovecot configuration
	if err := c.updateDovecotConfig(csrPem, keyPem); err != nil {
		return err
	}

	// Restart Postfix and Dovecot services
	if err := c.restartPostfix(); err != nil {
		return err
	}

	if err := c.restartDovecot(); err != nil {
		return err
	}

	return nil
}

// SetSNI configures SSL certificate for SNI
func (c *Certificate) SetSNI(domain, csrPem, keyPem string) error {
	// Validate certificate data
	if err := c.verifyCertificate(csrPem, keyPem); err != nil {
		return err
	}

	// Update Postfix configuration
	if err := c.updatePostfixVMailConfig(domain, csrPem, keyPem); err != nil {
		return err
	}

	// Update Dovecot SNI configuration
	if err := c.updateDovecotSNIConfig(domain, csrPem, keyPem); err != nil {
		return err
	}

	// Restart Postfix and Dovecot services
	if err := c.restartPostfix(); err != nil {
		return err
	}

	if err := c.restartDovecot(); err != nil {
		return err
	}

	return nil
}

// SetPostfixSSL configures SSL certificate for Postfix
func (c *Certificate) SetPostfixSSL(csrPem, keyPem string) error {
	// Validate certificate data
	if err := c.verifyCertificate(csrPem, keyPem); err != nil {
		return err
	}

	// Update Postfix configuration
	if err := c.updatePostfixConfig(csrPem, keyPem); err != nil {
		return err
	}

	// Update Postfix Master configuration
	if err := c.SetPostfixMasterSSL(); err != nil {
		return err
	}

	// Restart Postfix service
	if err := c.restartPostfix(); err != nil {
		return err
	}

	return nil
}

// SetPostfixMasterSSL enables SSL for Postfix Master
func (c *Certificate) SetPostfixMasterSSL() error {
	// Read Postfix Master configuration
	content, err := public.ReadFile(consts.POSTFIX_MASTER_CONF)
	if err != nil {
		return fmt.Errorf("failed to read postfix master config: %v", err)
	}

	content, err = gregex.ReplaceString(`\n*#\s*-o\s+smtpd_tls_auth_only=yes`, "\n  -o smtpd_tls_auth_only=yes", content)

	if err != nil {
		return fmt.Errorf("failed to update postfix master config: %v", err)
	}

	content, err = gregex.ReplaceString(`\n*#\s*-o\s+smtpd_tls_wrappermode=yes`, "\\n  -o smtpd_tls_wrappermode=yes", content)

	if err != nil {
		return fmt.Errorf("failed to update postfix master config: %v", err)
	}

	// Update Postfix Master configuration
	if err := os.WriteFile(c.PostfixMasterConf, []byte(content), configFileMode); err != nil {
		return fmt.Errorf("failed to write postfix master config: %v", err)
	}

	return nil
}

// SetDovecotSSL configures SSL certificate for Dovecot
func (c *Certificate) SetDovecotSSL(csrPem, keyPem string) error {
	// Validate certificate data
	if err := c.verifyCertificate(csrPem, keyPem); err != nil {
		return err
	}

	// Update Dovecot configuration
	if err := c.updateDovecotConfig(csrPem, keyPem); err != nil {
		return err
	}

	// Restart Dovecot service
	if err := c.restartDovecot(); err != nil {
		return err
	}

	return nil
}

// verifyCertificate validates certificate data
func (c *Certificate) verifyCertificate(csrPem, keyPem string) error {
	// Check if certificate data is empty
	if csrPem == "" {
		return fmt.Errorf("certificate data is empty")
	}
	if keyPem == "" {
		return fmt.Errorf("private key data is empty")
	}

	// Validate certificate
	cInfo := acme.GetCertInfo(csrPem)

	if cInfo.Endtime == 0 {
		return fmt.Errorf("certificate is invalid")
	}

	return nil
}

// updatePostfixConfig updates Postfix configuration with new certificate
func (c *Certificate) updatePostfixConfig(csrPem, keyPem string) error {
	mainCf := public.AbsPath(consts.POSTFIX_MAIN_CONF)
	content, err := os.ReadFile(mainCf)
	if err != nil {
		return fmt.Errorf("failed to read postfix config: %v", err)
	}

	// Write certificate and key to files
	certPath := public.AbsPath(filepath.Join(consts.SSL_PATH, "postfix.crt"))
	keyPath := public.AbsPath(filepath.Join(consts.SSL_PATH, "postfix.key"))

	if err := writeFileWithMode(certPath, []byte(csrPem), certFileMode); err != nil {
		return fmt.Errorf("failed to write certificate file: %v", err)
	}

	if err := writeFileWithMode(keyPath, []byte(keyPem), privateKeyFileMode); err != nil {
		return fmt.Errorf("failed to write key file: %v", err)
	}

	// Update SSL certificate configuration
	config := string(content)
	config = c.updateConfigLine(config, "smtpd_tls_key_file", keyPath)
	config = c.updateConfigLine(config, "smtpd_tls_cert_file", certPath)

	if err := os.WriteFile(mainCf, []byte(config), configFileMode); err != nil {
		return fmt.Errorf("failed to write postfix config: %v", err)
	}

	return nil
}

// SetPostfixVMailCert configures SSL certificate for Postfix virtual mail
func (c *Certificate) SetPostfixVMailCert(domain, csrPem, keyPem string) error {
	// Validate certificate data
	if err := c.verifyCertificate(csrPem, keyPem); err != nil {
		return err
	}

	// Update Postfix Master configuration
	if err := c.SetPostfixMasterSSL(); err != nil {
		return err
	}

	// Update Postfix virtual mail configuration
	if err := c.updatePostfixVMailConfig(domain, csrPem, keyPem); err != nil {
		return err
	}

	// Restart Postfix service
	if err := c.restartPostfix(); err != nil {
		return err
	}

	return nil
}

// updatePostfixVMailConfig updates Postfix virtual mail configuration
func (c *Certificate) updatePostfixVMailConfig(domain, csrPem, keyPem string) error {
	// 域名会拼进证书路径和 SNI 映射，先确认是合法主机名（防路径穿越和配置注入）
	if !IsValidHostname(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}

	// Ensure domain directory exists
	domainDir := filepath.Join(consts.SSL_PATH, domain)
	if err := os.MkdirAll(domainDir, 0755); err != nil {
		return fmt.Errorf("failed to create domain directory: %v", err)
	}

	vmailCert := filepath.Join(domainDir, "fullchain.pem")
	vmailKey := filepath.Join(domainDir, "privkey.pem")

	// Write certificate and key to files
	if err := writeFileWithMode(vmailCert, []byte(csrPem), certFileMode); err != nil {
		return fmt.Errorf("failed to write certificate file: %v", err)
	}

	if err := writeFileWithMode(vmailKey, []byte(keyPem), privateKeyFileMode); err != nil {
		return fmt.Errorf("failed to write key file: %v", err)
	}

	host := public.FormatMX(domain)
	if !IsValidHostname(host) {
		return fmt.Errorf("invalid mail hostname %q", host)
	}

	// Create SNI mapping table
	if err := c.updatePostfixSNIMap(host, vmailCert, vmailKey); err != nil {
		return fmt.Errorf("failed to update SNI map: %v", err)
	}

	return nil
}

// updatePostfixSNIMap updates Postfix SNI mapping table
func (c *Certificate) updatePostfixSNIMap(domain, certPath, keyPath string) error {
	// Read Postfix configuration file
	content, err := os.ReadFile(c.PostfixSNIPath)
	if err != nil {
		return fmt.Errorf("failed to read postfix config: %v", err)
	}

	// Update SNI mapping table
	newContent := upsertSNIMapLine(string(content), domain, keyPath, certPath)

	if err := os.WriteFile(c.PostfixSNIPath, []byte(newContent), configFileMode); err != nil {
		return fmt.Errorf("failed to write postfix config: %v", err)
	}

	dk, err := c.dockerApiClient()
	if err != nil {
		return err
	}

	// Rehash configuration
	if _, err := dk.ExecCommandByName(context.Background(), consts.SERVICES.Postfix, []string{"postmap", "/etc/postfix/conf/vmail_ssl.map"}, "root"); err != nil {
		return fmt.Errorf("failed to hash postfix config: %v", err)
	}

	return nil
}

// upsertSNIMapLine 更新或追加 SNI 映射里某个主机名的那一行。按第一列精确匹配主机名（不区分大小写，
// 与 postmap 默认把键折叠成小写一致）：以前用 HasPrefix，给 mail.a.com 设证书会改掉 mail.a.com.cn 那一行
func upsertSNIMapLine(content, host, keyPath, certPath string) string {
	entry := fmt.Sprintf("%s %s %s", host, keyPath, certPath)
	lines := strings.Split(content, "\n")

	for i, line := range lines {
		if fields := strings.Fields(line); len(fields) > 0 && strings.EqualFold(fields[0], host) {
			lines[i] = entry
			return strings.Join(lines, "\n")
		}
	}

	return strings.Join(append(lines, entry), "\n")
}

// updateDovecotConfig updates Dovecot configuration with new certificate
func (c *Certificate) updateDovecotConfig(csrPem, keyPem string) error {
	dovecotConf := c.DovecotSslConf
	content, err := os.ReadFile(dovecotConf)
	if err != nil {
		return fmt.Errorf("failed to read dovecot config: %v", err)
	}

	// Write certificate and key to files
	certPath := public.AbsPath(filepath.Join(consts.SSL_PATH, "dovecot.crt"))
	keyPath := public.AbsPath(filepath.Join(consts.SSL_PATH, "dovecot.key"))

	if err := writeFileWithMode(certPath, []byte(csrPem), certFileMode); err != nil {
		return fmt.Errorf("failed to write certificate file: %v", err)
	}

	if err := writeFileWithMode(keyPath, []byte(keyPem), privateKeyFileMode); err != nil {
		return fmt.Errorf("failed to write key file: %v", err)
	}

	// Update SSL certificate configuration
	config := string(content)
	config = c.updateConfigLine(config, "ssl_cert", "<"+certPath)
	config = c.updateConfigLine(config, "ssl_key", "<"+keyPath)

	if err := os.WriteFile(dovecotConf, []byte(config), configFileMode); err != nil {
		return fmt.Errorf("failed to write dovecot config: %v", err)
	}

	return nil
}

// updateDovecotSNIConfig updates Dovecot SNI configuration
func (c *Certificate) updateDovecotSNIConfig(domain, certPem, keyPem string) error {
	// 域名会拼进证书路径和 dovecot 配置，先确认是合法主机名（防路径穿越和配置注入）
	if !IsValidHostname(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}

	// Ensure domain directory exists
	domainDir := filepath.Join(consts.SSL_PATH, domain)
	if err := os.MkdirAll(domainDir, 0755); err != nil {
		return fmt.Errorf("failed to create domain directory: %v", err)
	}

	sniCert := filepath.Join(domainDir, "fullchain.pem")
	sniKey := filepath.Join(domainDir, "privkey.pem")

	// Write certificate and key to files
	if err := writeFileWithMode(sniCert, []byte(certPem), certFileMode); err != nil {
		return fmt.Errorf("failed to write certificate file: %v", err)
	}

	if err := writeFileWithMode(sniKey, []byte(keyPem), privateKeyFileMode); err != nil {
		return fmt.Errorf("failed to write key file: %v", err)
	}

	// Read Dovecot configuration file
	content, err := public.ReadFile(c.DovecotSslConf)
	if err != nil {
		return fmt.Errorf("failed to read dovecot config: %v", err)
	}

	host := public.FormatMX(domain)
	if !IsValidHostname(host) {
		return fmt.Errorf("invalid mail hostname %q", host)
	}

	content = replaceDovecotSNIBlock(content, host, sniCert, sniKey)

	// Update SNI configuration
	if err := os.WriteFile(c.DovecotSslConf, []byte(content), configFileMode); err != nil {
		return fmt.Errorf("failed to write dovecot config: %v", err)
	}

	return nil
}

// replaceDovecotSNIBlock 更新或追加某个主机名的 dovecot local_name 配置块。
// 起止标记按整行匹配、主机名经 QuoteMeta 转义、非贪婪匹配到对应的结束标记：以前域名未转义且
// [\s\S]+ 贪婪匹配，给 mail.a.com 设证书会把 mail.a.com.cn 等其他域名的配置块一起改坏。
func replaceDovecotSNIBlock(content, host, certPath, keyPath string) string {
	block := "#DOMAIN_SSL_BEGIN_" + host +
		"\nlocal_name " + host +
		" {\n    ssl_cert = < " + certPath +
		"\n    ssl_key = < " + keyPath +
		"\n}\n#DOMAIN_SSL_END_" + host

	quoted := regexp.QuoteMeta(host)
	re := regexp.MustCompile(`(?m)^#DOMAIN_SSL_BEGIN_` + quoted + `[ \t]*\r?$[\s\S]*?^#DOMAIN_SSL_END_` + quoted + `[ \t]*\r?$`)

	if re.MatchString(content) {
		// 按字面替换，路径里的 $ 不会被当成分组引用
		return re.ReplaceAllLiteralString(content, block)
	}

	return content + "\n" + block + "\n"
}

// updateConfigLine updates a configuration line in config file
func (c *Certificate) updateConfigLine(config, key, value string) string {
	lines := strings.Split(config, "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key) && strings.Contains(line, "=") {
			lines[i] = key + " = " + value
			return strings.Join(lines, "\n")
		}
	}
	return config + "\n" + key + " = " + value
}

// restartPostfix restarts Postfix service
func (c *Certificate) restartPostfix() error {
	dk, err := c.dockerApiClient()
	if err != nil {
		return err
	}

	// Restart Postfix container
	if err := dk.RestartContainerByName(context.Background(), consts.SERVICES.Postfix); err != nil {
		return fmt.Errorf("failed to restart postfix container: %v", err)
	}

	return nil
}

// restartDovecot restarts Dovecot service
func (c *Certificate) restartDovecot() error {
	dk, err := c.dockerApiClient()
	if err != nil {
		return err
	}

	// Restart Dovecot container
	if err := dk.RestartContainerByName(context.Background(), consts.SERVICES.Dovecot); err != nil {
		return fmt.Errorf("failed to restart dovecot container: %v", err)
	}

	return nil
}

// GetSSLStatus checks SSL certificate status
func (c *Certificate) GetSSLStatus(domain string) (bool, error) {
	// Check Postfix certificate
	csrPath := filepath.Join(consts.SSL_PATH, domain, "/fullchain.pem")
	ketPath := filepath.Join(consts.SSL_PATH, domain, "/privkey.pem")

	return c.checkCertificateFiles(csrPath, ketPath), nil
}

// GetSSLInfo retrieves SSL certificate information
func (c *Certificate) GetSSLInfo(domain string) (certInfo v1.CertInfo, err error) {
	// First try to get certificate from database (acme managed certificates)

	certInfo, err = c.getSSLInfoFromDatabase(domain)
	if err == nil && certInfo.Endtime > 0 {
		return certInfo, err
	}

	// Fallback to file system (legacy certificates)
	return c.getSSLInfoFromFiles(domain)
}

// getSSLInfoFromDatabase retrieves SSL certificate from database
func (c *Certificate) getSSLInfoFromDatabase(domain string) (certInfo v1.CertInfo, err error) {
	// Query certificate from letsencrypts table
	var cert struct {
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"private_key"`
		Endtime     int    `json:"endtime"`
		Status      int    `json:"status"`
		Subject     string `json:"subject"`
		Issuer      string `json:"issuer"`
		NotAfter    string `json:"not_after"`
		NotBefore   string `json:"not_before"`
		Dns         string `json:"dns"`
	}

	err = g.DB().Model("letsencrypts").
		Where("dns::jsonb ? $1", public.FormatMX(domain)).
		Where("status = 1").
		Where("endtime > ?", time.Now().Unix()).
		Order("endtime desc").
		Limit(1).
		Scan(&cert)

	if err != nil {
		return certInfo, fmt.Errorf("certificate not found in database: %v", err)
	}

	if cert.Certificate == "" {
		return certInfo, fmt.Errorf("certificate content is empty in database")
	}

	// Parse certificate information
	err = gconv.Struct(acme.GetCertInfo(cert.Certificate), &certInfo)
	if err != nil {
		return certInfo, fmt.Errorf("failed to parse certificate info: %v", err)
	}

	// Set certificate content
	certInfo.CertPem = cert.Certificate
	certInfo.KeyPem = cert.PrivateKey

	return certInfo, nil
}

// getSSLInfoFromFiles retrieves SSL certificate from file system (legacy method)
func (c *Certificate) getSSLInfoFromFiles(domain string) (certInfo v1.CertInfo, err error) {
	csrPath := filepath.Join(consts.SSL_PATH, domain, "/fullchain.pem")
	keyPath := filepath.Join(consts.SSL_PATH, domain, "/privkey.pem")

	if !c.checkCertificateFiles(csrPath, keyPath) {
		return certInfo, nil
	}

	crtPem, err := public.ReadFile(csrPath)
	if err != nil {
		return certInfo, err
	}

	// Get certificate information
	err = gconv.Struct(acme.GetCertInfo(crtPem), &certInfo)

	if err == nil {
		certInfo.CertPem = crtPem
		certInfo.KeyPem, err = public.ReadFile(keyPath)
		if err != nil {
			return certInfo, err
		}
	}

	return certInfo, err
}

// checkCertificateFiles verifies certificate files exist
func (c *Certificate) checkCertificateFiles(certPath, keyPath string) bool {
	if _, err := os.Stat(certPath); os.IsNotExist(err) {
		return false
	}

	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		return false
	}

	return true
}
