package controllers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beego/beego/v2/client/orm"
	clientconfig "github.com/d3vilh/openvpn-server-config/client/client-config"
	serverconfig "github.com/d3vilh/openvpn-server-config/server/config"
	"github.com/d3vilh/openvpn-ui/models"
	"github.com/d3vilh/openvpn-ui/state"
)

func mustECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return key
}

func certDER(t *testing.T, template, parent *x509.Certificate, pub, parentKey interface{}) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, parentKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return der
}

func pemBlock(bType string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: bType, Bytes: b})
}

func throwawayPKI(t *testing.T) (caCertPEM, clientCertPEM, clientKeyPEM []byte) {
	t.Helper()

	caKey := mustECKey(t)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	caDER := certDER(t, caTmpl, caTmpl, caKey.Public(), caKey)
	caCertPEM = pemBlock("CERTIFICATE", caDER)

	clientKey := mustECKey(t)
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER := certDER(t, clientTmpl, caTmpl, clientKey.Public(), caKey)
	clientCertPEM = pemBlock("CERTIFICATE", clientDER)

	clientKeyDer, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey: %v", err)
	}
	clientKeyPEM = pemBlock("PRIVATE KEY", clientKeyDer)

	return caCertPEM, clientCertPEM, clientKeyPEM
}

func writePKIFiles(t *testing.T, dir, name string, caCert, clientCert, clientKey, taKey []byte) {
	t.Helper()
	pki := filepath.Join(dir, "pki")
	if err := os.MkdirAll(filepath.Join(pki, "issued"), 0755); err != nil {
		t.Fatalf("mkdir pki/issued: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(pki, "private"), 0755); err != nil {
		t.Fatalf("mkdir pki/private: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pki, "ca.crt"), caCert, 0644); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pki, "issued", name+".crt"), clientCert, 0644); err != nil {
		t.Fatalf("write client cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pki, "private", name+".key"), clientKey, 0644); err != nil {
		t.Fatalf("write client key: %v", err)
	}
	if taKey != nil {
		if err := os.WriteFile(filepath.Join(pki, "ta.key"), taKey, 0644); err != nil {
			t.Fatalf("write ta.key: %v", err)
		}
	}
}

func setupInMemoryDB(t *testing.T) {
	t.Helper()
	orm.RegisterDriver("sqlite3", orm.DRSqlite)
	if err := orm.RegisterDataBase("default", "sqlite3", "file::memory:?cache=shared"); err != nil {
		t.Fatalf("RegisterDataBase: %v", err)
	}
	orm.RegisterModel(new(models.OVClientConfig), new(models.OVConfig))
	if err := orm.RunSyncdb("default", false, true); err != nil {
		t.Fatalf("RunSyncdb: %v", err)
	}
}

func insertDefaultRows(t *testing.T) {
	t.Helper()
	ovc := &models.OVClientConfig{Profile: "default"}
	ovc.Config = clientconfig.New()
	ovc.Config.ServerAddress = "10.0.0.9"
	ovc.Config.OpenVpnServerPort = "1194"
	ovc.Config.Proto = "udp"
	ovc.Config.Cipher = "AES-128-GCM"
	ovc.Config.Auth = "SHA512"
	ovc.Config.AuthNoCache = "auth-nocache"
	ovc.Config.TlsClient = "tls-client"
	ovc.Config.RedirectGateway = "redirect-gateway def1"
	ovc.Config.Verbose = "3"
	ovc.Config.AuthUserPass = ""
	ovc.Config.OVClientUser = ""
	ovc.Config.OVClientGroup = ""
	if err := ovc.Insert(); err != nil {
		t.Fatalf("insert OVClientConfig: %v", err)
	}

	ov := &models.OVConfig{Profile: "default"}
	ov.Config.TLSControlChannel = "tls-crypt pki/ta.key"
	if err := ov.Insert(); err != nil {
		t.Fatalf("insert OVConfig: %v", err)
	}
}

func TestTemplateRendersCorrectLayout(t *testing.T) {
	caCert, clientCert, clientKey := throwawayPKI(t)

	cfg := clientconfig.New()
	cfg.Ca = "JUNK BEFORE\n" + string(caCert) + "\nJUNK AFTER"
	cfg.Cert = "JUNK BEFORE\n" + string(clientCert) + "\nJUNK AFTER"
	key, err := normalizePrivateKey(clientKey)
	if err != nil {
		t.Fatalf("normalizePrivateKey: %v", err)
	}
	cfg.Key = string(key)
	cfg.Ta = ""
	cfg.Cipher = "AES-128-GCM"
	cfg.Auth = "SHA512"
	cfg.ServerAddress = "10.0.0.9"
	cfg.OpenVpnServerPort = "1194"
	cfg.Verbose = "3"
	cfg.AuthNoCache = "auth-nocache"
	cfg.TlsClient = "tls-client"
	cfg.RedirectGateway = "redirect-gateway def1"
	cfg.AuthUserPass = ""
	cfg.CustomConfOne = "#Custom Option One"
	cfg.CustomConfTwo = "#Custom Option Two"
	cfg.CustomConfThree = "#Custom Option Three"
	cfg.OVClientUser = ""
	cfg.OVClientGroup = ""

	tpl, err := os.ReadFile(filepath.Join("..", "conf", "openvpn-client-config.tpl"))
	if err != nil {
		t.Fatalf("read tpl: %v", err)
	}
	out, err := clientconfig.GetText(string(tpl), cfg)
	if err != nil {
		t.Fatalf("GetText: %v", err)
	}

	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")

	expected := []string{
		"client",
		"dev tun",
		"proto udp",
		"float",
		"nobind",
		"resolv-retry infinite",
		"remote-cert-tls server",
		"persist-key",
		"persist-tun",
		"verb 3",
		"cipher AES-128-GCM",
		"auth SHA512",
		"remote 10.0.0.9 1194",
	}
	for i, e := range expected {
		if i >= len(lines) || lines[i] != e {
			t.Fatalf("line %d: expected %q, got %q", i, e, safeLine(lines, i))
		}
	}

	caSection := extractSection(out, "<ca>", "</ca>")
	if countPEMBlocks(caSection) != 1 {
		t.Fatalf("ca section must have exactly 1 PEM block, got %d:\n%s", countPEMBlocks(caSection), caSection)
	}
	if strings.Contains(caSection, "JUNK") {
		t.Fatalf("ca section contains junk text:\n%s", caSection)
	}

	certSection := extractSection(out, "<cert>", "</cert>")
	if countPEMBlocks(certSection) != 1 {
		t.Fatalf("cert section must have exactly 1 PEM block, got %d", countPEMBlocks(certSection))
	}
	if strings.Contains(certSection, "JUNK") {
		t.Fatalf("cert section contains junk text:\n%s", certSection)
	}

	keySection := extractSection(out, "<key>", "</key>")
	if countPEMBlocks(keySection) != 1 {
		t.Fatalf("key section must have exactly 1 PEM block, got %d", countPEMBlocks(keySection))
	}
	if !strings.Contains(keySection, "-----BEGIN EC PRIVATE KEY-----") {
		t.Fatalf("key block must be EC PRIVATE KEY:\n%s", keySection)
	}

	if strings.Contains(out, "<tls-crypt>") {
		t.Fatalf("no <tls-crypt> expected when Ta is empty:\n%s", out)
	}
	if strings.Contains(out, "user ") {
		t.Fatalf("no 'user ' line expected when OVClientUser is empty:\n%s", out)
	}
	if strings.Contains(out, "group ") {
		t.Fatalf("no 'group ' line expected when OVClientGroup is empty:\n%s", out)
	}
	if !strings.HasSuffix(strings.TrimRight(out, "\r\n"), "# Auto generated by OpenVPN-UI v.0.9.5.6") {
		t.Fatalf("missing footer:\n%s", out)
	}
}

func TestTemplateTaPresent(t *testing.T) {
	_, clientCert, clientKey := throwawayPKI(t)
	caKey := mustECKey(t)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caCert := pemBlock("CERTIFICATE", certDER(t, caTmpl, caTmpl, caKey.Public(), caKey))

	cfg := clientconfig.New()
	cfg.Ca = string(caCert)
	cfg.Cert = string(clientCert)
	cfg.Key = string(clientKey)
	cfg.Ta = "-----BEGIN OpenVPN Static key V1-----\nTAKEYCONTENT\n-----END OpenVPN Static key V1-----\n"
	cfg.Cipher = "AES-128-GCM"
	cfg.Auth = "SHA512"
	cfg.ServerAddress = "10.0.0.9"
	cfg.OpenVpnServerPort = "1194"
	cfg.Verbose = "3"
	cfg.AuthNoCache = "auth-nocache"
	cfg.TlsClient = "tls-client"
	cfg.RedirectGateway = "redirect-gateway def1"
	cfg.AuthUserPass = ""
	cfg.CustomConfOne = "#Custom Option One"
	cfg.CustomConfTwo = "#Custom Option Two"
	cfg.CustomConfThree = "#Custom Option Three"

	tpl, err := os.ReadFile(filepath.Join("..", "conf", "openvpn-client-config.tpl"))
	if err != nil {
		t.Fatalf("read tpl: %v", err)
	}
	out, err := clientconfig.GetText(string(tpl), cfg)
	if err != nil {
		t.Fatalf("GetText: %v", err)
	}

	if !strings.Contains(out, "<tls-crypt>") {
		t.Fatalf("expected <tls-crypt> present:\n%s", out)
	}
	if !strings.Contains(out, "TAKEYCONTENT") {
		t.Fatalf("expected Ta contents inside <tls-crypt>:\n%s", out)
	}
}

func TestTemplateUserGroup(t *testing.T) {
	caKey := mustECKey(t)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caCert := pemBlock("CERTIFICATE", certDER(t, caTmpl, caTmpl, caKey.Public(), caKey))

	clientKey := mustECKey(t)
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test-client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientCert := pemBlock("CERTIFICATE", certDER(t, clientTmpl, caTmpl, clientKey.Public(), caKey))
	clientKeyDer, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	clientKeyPEM := pemBlock("PRIVATE KEY", clientKeyDer)

	cfg := clientconfig.New()
	cfg.Ca = string(caCert)
	cfg.Cert = string(clientCert)
	cfg.Key = string(clientKeyPEM)
	cfg.Ta = ""
	cfg.Cipher = "AES-128-GCM"
	cfg.Auth = "SHA512"
	cfg.ServerAddress = "10.0.0.9"
	cfg.OpenVpnServerPort = "1194"
	cfg.Verbose = "3"

	tpl, _ := os.ReadFile(filepath.Join("..", "conf", "openvpn-client-config.tpl"))

	cfg.OVClientUser = "nobody"
	cfg.OVClientGroup = ""
	out, _ := clientconfig.GetText(string(tpl), cfg)
	if !strings.Contains(out, "user nobody") {
		t.Fatalf("expected 'user nobody':\n%s", out)
	}

	cfg.OVClientUser = ""
	cfg.OVClientGroup = ""
	out, _ = clientconfig.GetText(string(tpl), cfg)
	if strings.Contains(out, "user ") {
		t.Fatalf("expected no 'user ' line:\n%s", out)
	}
	if strings.Contains(out, "group ") {
		t.Fatalf("expected no 'group ' line:\n%s", out)
	}
}

func TestPemBlockOnlyStripsJunk(t *testing.T) {
	junk := "some random text\n-----BEGIN CERTIFICATE-----\nBASE64DATA\n-----END CERTIFICATE-----\nmore junk\n"
	out, err := pemBlockOnly([]byte(junk), "test cert")
	if err != nil {
		t.Fatalf("pemBlockOnly: %v", err)
	}
	if !strings.Contains(string(out), "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("output missing PEM header:\n%s", string(out))
	}
	if strings.Contains(string(out), "random text") || strings.Contains(string(out), "more junk") {
		t.Fatalf("output contains junk:\n%s", string(out))
	}
	if countPEMBlocks(string(out)) != 1 {
		t.Fatalf("expected exactly 1 PEM block")
	}
}

func TestPemBlockOnlyErrorsOnNoPEM(t *testing.T) {
	_, err := pemBlockOnly([]byte("just junk text, no pem"), "test")
	if err == nil {
		t.Fatal("expected error when no PEM block present")
	}
}

func TestNormalizePrivateKeyPKCS8ECToECPrivateKey(t *testing.T) {
	key := mustECKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pkcs8PEM := pemBlock("PRIVATE KEY", der)

	out, err := normalizePrivateKey(pkcs8PEM)
	if err != nil {
		t.Fatalf("normalizePrivateKey: %v", err)
	}
	if !strings.Contains(string(out), "-----BEGIN EC PRIVATE KEY-----") {
		t.Fatalf("expected EC PRIVATE KEY block:\n%s", string(out))
	}
	if strings.Contains(string(out), "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("should not retain PKCS#8 wrapper:\n%s", string(out))
	}
}

func TestNormalizePrivateKeyAlreadyECUnchanged(t *testing.T) {
	key := mustECKey(t)
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal ec: %v", err)
	}
	ecPEM := pemBlock("EC PRIVATE KEY", der)

	out, err := normalizePrivateKey(ecPEM)
	if err != nil {
		t.Fatalf("normalizePrivateKey: %v", err)
	}
	if string(out) != string(ecPEM) {
		t.Fatalf("already-EC key must be byte-identical")
	}
}

func TestNormalizePrivateKeyNonPEMUnchanged(t *testing.T) {
	in := "-----BEGIN FOO-----\nnotreally\n-----END FOO-----\n"
	out, err := normalizePrivateKey([]byte(in))
	if err != nil {
		t.Fatalf("normalizePrivateKey: %v", err)
	}
	if string(out) != in {
		t.Fatalf("non-PKCS8 input must be byte-identical:\n%s", string(out))
	}
}

func TestTaFromServerConfigEmptyAndComment(t *testing.T) {
	dir := t.TempDir()
	empty := serverconfig.Config{TLSControlChannel: ""}
	out, err := taFromServerConfig(models.OVConfig{Profile: "default", Config: empty}, dir)
	if err != nil {
		t.Fatalf("taFromServerConfig(empty): %v", err)
	}
	if out != "" {
		t.Fatalf("expected empty Ta, got %q", out)
	}

	comment := serverconfig.Config{TLSControlChannel: "# disabled"}
	out, err = taFromServerConfig(models.OVConfig{Profile: "default", Config: comment}, dir)
	if err != nil {
		t.Fatalf("taFromServerConfig(comment): %v", err)
	}
	if out != "" {
		t.Fatalf("expected empty Ta for comment, got %q", out)
	}
}

func TestTaFromServerConfigReal(t *testing.T) {
	dir := t.TempDir()
	taContent := "-----BEGIN OpenVPN Static key V1-----\nREALTAKEY\n-----END OpenVPN Static key V1-----\n"
	if err := os.WriteFile(filepath.Join(dir, "ta.key"), []byte(taContent), 0644); err != nil {
		t.Fatalf("write ta.key: %v", err)
	}
	real := serverconfig.Config{TLSControlChannel: "tls-crypt pki/ta.key"}
	out, err := taFromServerConfig(models.OVConfig{Profile: "default", Config: real}, dir)
	if err != nil {
		t.Fatalf("taFromServerConfig(real): %v", err)
	}
	if strings.TrimSpace(out) != strings.TrimSpace(taContent) {
		t.Fatalf("ta key content mismatch:\n got %q\nwant %q", out, taContent)
	}
}

func TestTaFromServerConfigMissingFileErrors(t *testing.T) {
	dir := t.TempDir()
	real := serverconfig.Config{TLSControlChannel: "tls-crypt pki/ta.key"}
	_, err := taFromServerConfig(models.OVConfig{Profile: "default", Config: real}, dir)
	if err == nil {
		t.Fatal("expected error when ta.key missing")
	}
}

func TestSaveClientConfig(t *testing.T) {
	caCert, clientCert, clientKey := throwawayPKI(t)
	taKey := []byte("-----BEGIN OpenVPN Static key V1-----\nTAKEYCONTENT\n-----END OpenVPN Static key V1-----\n")

	dir := t.TempDir()
	writePKIFiles(t, dir, "testclient", caCert, clientCert, clientKey, taKey)
	if err := os.MkdirAll(filepath.Join(dir, "clients"), 0755); err != nil {
		t.Fatalf("mkdir clients: %v", err)
	}

	setupInMemoryDB(t)
	insertDefaultRows(t)
	state.GlobalCfg.OVConfigPath = dir

	c := &CertificatesController{ConfigDir: "../conf"}
	keysPath := filepath.Join(dir, "pki/issued")
	destPath := filepath.Join(dir, "clients", "testclient.ovpn")

	assertLayout := func(t *testing.T, out string) {
		t.Helper()
		lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
		expected := []string{
			"client",
			"dev tun",
			"proto udp",
			"float",
			"nobind",
			"resolv-retry infinite",
			"remote-cert-tls server",
			"persist-key",
			"persist-tun",
			"verb 3",
			"cipher AES-128-GCM",
			"auth SHA512",
			"remote 10.0.0.9 1194",
		}
		for i, e := range expected {
			if i >= len(lines) || lines[i] != e {
				t.Fatalf("line %d: expected %q, got %q", i, e, safeLine(lines, i))
			}
		}
		if !strings.HasSuffix(strings.TrimRight(out, "\r\n"), "# Auto generated by OpenVPN-UI v.0.9.5.6") {
			t.Fatalf("missing footer:\n%s", out)
		}
	}

	t.Run("renders full ovpn with tls-crypt", func(t *testing.T) {
		got, err := c.saveClientConfig(keysPath, "testclient")
		if err != nil {
			t.Fatalf("saveClientConfig: %v", err)
		}
		if got != destPath {
			t.Fatalf("unexpected dest path %q, want %q", got, destPath)
		}
		data, err := os.ReadFile(destPath)
		if err != nil {
			t.Fatalf("read dest file: %v", err)
		}
		out := string(data)
		assertLayout(t, out)
		if !strings.Contains(out, "<tls-crypt>") {
			t.Fatalf("expected <tls-crypt> section:\n%s", out)
		}
		if !strings.Contains(out, "TAKEYCONTENT") {
			t.Fatalf("expected ta.key contents inside <tls-crypt>:\n%s", out)
		}
		if strings.Contains(out, "user ") {
			t.Fatalf("unexpected 'user ' line:\n%s", out)
		}
		if strings.Contains(out, "group ") {
			t.Fatalf("unexpected 'group ' line:\n%s", out)
		}
	})

	t.Run("omits tls-crypt when TLSControlChannel is empty", func(t *testing.T) {
		ov := &models.OVConfig{Profile: "default"}
		if err := ov.Read("Profile"); err != nil {
			t.Fatalf("read OVConfig: %v", err)
		}
		ov.Config.TLSControlChannel = ""
		if err := ov.Update(); err != nil {
			t.Fatalf("update OVConfig: %v", err)
		}
		out, err := c.saveClientConfig(keysPath, "testclient")
		if err != nil {
			t.Fatalf("saveClientConfig: %v", err)
		}
		if strings.Contains(out, "<tls-crypt>") {
			t.Fatalf("unexpected <tls-crypt> section:\n%s", out)
		}
	})

	t.Run("omits user and group lines when unset", func(t *testing.T) {
		ovc := &models.OVClientConfig{Profile: "default"}
		if err := ovc.Read("Profile"); err != nil {
			t.Fatalf("read OVClientConfig: %v", err)
		}
		ovc.OVClientUser = ""
		ovc.OVClientGroup = ""
		if err := ovc.Update(); err != nil {
			t.Fatalf("update OVClientConfig: %v", err)
		}
		out, err := c.saveClientConfig(keysPath, "testclient")
		if err != nil {
			t.Fatalf("saveClientConfig: %v", err)
		}
		if strings.Contains(out, "user ") {
			t.Fatalf("unexpected 'user ' line:\n%s", out)
		}
		if strings.Contains(out, "group ") {
			t.Fatalf("unexpected 'group ' line:\n%s", out)
		}
	})

	t.Run("errors on missing ca.crt and creates no dest file", func(t *testing.T) {
		if err := os.Remove(filepath.Join(dir, "pki", "ca.crt")); err != nil {
			t.Fatalf("remove ca.crt: %v", err)
		}
		missingDest := filepath.Join(dir, "clients", "missing.ovpn")
		if _, err := c.saveClientConfig(keysPath, "missingclient"); err == nil {
			t.Fatal("expected error when ca.crt is missing")
		}
		if _, err := os.Stat(missingDest); !os.IsNotExist(err) {
			t.Fatalf("dest file must not be created on error: %v", err)
		}
	})
}

func safeLine(lines []string, i int) string {
	if i < 0 || i >= len(lines) {
		return "<out of range>"
	}
	return lines[i]
}

func extractSection(s, open, close string) string {
	start := strings.Index(s, open)
	if start < 0 {
		return ""
	}
	start += len(open)
	end := strings.Index(s[start:], close)
	if end < 0 {
		return s[start:]
	}
	return s[start : start+end]
}

func countPEMBlocks(s string) int {
	return strings.Count(s, "-----BEGIN")
}

var _ = state.GlobalCfg
