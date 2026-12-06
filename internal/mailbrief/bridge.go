package mailbrief

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/imapread"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/smtpsend"
)

// Bridge is how the personal lanes reach Proton Mail Bridge: the proton
// lane's settings, plus Bridge's SMTP side.
type Bridge struct {
	IMAPAddr, IMAPSecurity string
	SMTPAddr, SMTPSecurity string
	CertPath, Folder       string
	User, Password         string
}

// LoadBridge reads the settings (PROTON_*).
func LoadBridge() Bridge {
	return Bridge{
		IMAPAddr:     Env("PROTON_BRIDGE_ADDR", "127.0.0.1:1143"),
		IMAPSecurity: strings.ToLower(Env("PROTON_BRIDGE_SECURITY", imapread.StartTLS)),
		SMTPAddr:     Env("PROTON_SMTP_ADDR", "127.0.0.1:1025"),
		SMTPSecurity: strings.ToLower(Env("PROTON_SMTP_SECURITY", imapread.StartTLS)),
		CertPath:     Env("PROTON_BRIDGE_CERT", layout.Conf("proton-bridge.pem")),
		Folder:       Env("PROTON_FOLDER", "INBOX"),
		User:         fleetenv.Secret("PROTON_BRIDGE_USER"),
		Password:     fleetenv.Secret("PROTON_BRIDGE_PASSWORD"),
	}
}

// Env is a setting with a default.
func Env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// Pin reads Bridge's certificate.
func (b Bridge) Pin() ([]byte, error) {
	if b.User == "" || b.Password == "" {
		return nil, errors.New("PROTON_BRIDGE_USER and PROTON_BRIDGE_PASSWORD must both be set " +
			"(Bridge's user name and mailbox password, from Bridge's account info; stored with cti-agent-secrets)")
	}
	// #nosec G304,G703 -- the operator's own PROTON_BRIDGE_CERT, a root-owned
	// file under /etc/cti-agent; reading the certificate they name is the point.
	pemBytes, err := os.ReadFile(b.CertPath)
	if err != nil {
		return nil, fmt.Errorf("Bridge certificate: %w (copy cert.pem from Bridge's folder to PROTON_BRIDGE_CERT)", err)
	}
	pin, err := imapread.LoadPin(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("Bridge certificate %s: %w", b.CertPath, err)
	}
	return pin, nil
}

// SMTP is the configuration for smtpsend.
func (b Bridge) SMTP(pin []byte) smtpsend.Config {
	return smtpsend.Config{Addr: b.SMTPAddr, Security: b.SMTPSecurity, PinnedCert: pin}
}

// IMAP opens an IMAP session and logs in.
func (b Bridge) IMAP(pin []byte) (*imapread.Client, error) {
	c, err := imapread.Dial(imapread.Config{Addr: b.IMAPAddr, Security: b.IMAPSecurity, PinnedCert: pin,
		Timeout: 10 * time.Minute, MaxMessageBytes: 64 << 10})
	if err != nil {
		return nil, err
	}
	if err := c.Login(b.User, b.Password); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}
