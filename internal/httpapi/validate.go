package httpapi

import (
	"regexp"
	"strings"
)

// Input validation to keep operator-supplied values out of remote root shell
// commands (project/domain/email are interpolated into systemctl/certbot) and
// out of the remote tokens file (frp username/token). Allowlist-only.
var (
	reProject  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	reHostname = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`)
	reEmail    = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$`)
	rePath     = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	reSSHUser  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reFrpName  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reFrpToken = regexp.MustCompile(`^[A-Za-z0-9._@:+-]{1,128}$`)
)

func validProject(s string) bool  { return reProject.MatchString(s) }
func validHostname(s string) bool { return s == "" || reHostname.MatchString(s) }
func validEmail(s string) bool    { return s == "" || reEmail.MatchString(s) }
func validSSHUser(s string) bool  { return reSSHUser.MatchString(s) }
func validFrpName(s string) bool  { return reFrpName.MatchString(s) }

func validPath(s string) bool {
	if !rePath.MatchString(s) {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." || seg == "." {
			return false
		}
	}
	return true
}

// validFrpToken forbids newlines, '=', and whitespace so it cannot inject
// extra lines or key=value pairs into the tokens file.
func validFrpToken(s string) bool { return reFrpToken.MatchString(s) }

// hasControlChars reports whether s contains any ASCII control character
// (< 0x20, including \r and \n) or DEL (0x7f).
func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}
