// Command keymaster holds the operator tools for a keymaster deployment:
// generating the signing key and the one-time enrollment token, recovering
// from lost or compromised passkeys, and checking that an MCP server is
// correctly protected.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const usage = `keymaster: operator tools for a keymaster authorization server

Usage:
  keymaster keygen --out FILE            write a new ES256 signing key (PEM, mode 0600)
                                         and print its key ID
  keymaster bootstrap-token --out FILE   write a one-time owner enrollment token
                                         (mode 0600) and print the SHA-256 hash for
                                         KEYMASTER_BOOTSTRAP_TOKEN_HASH
  keymaster recover --lost-passkeys|--compromised [--yes]
                                         reset owner state in Redis so a new
                                         bootstrap token can enroll a passkey;
                                         counts only, until --yes
  keymaster resources list | add URL NAME | remove URL
                                         list, pre-approve or remove servers
                                         (servers are normally added by
                                         approving their first connection)
  keymaster doctor MCP_URL [--issuer URL]
                                         check that an MCP server challenges with
                                         keymaster discovery and that the issuer's
                                         metadata suits ChatGPT, Claude and Gemini

Secrets are written to files, never printed. recover and resources read
KEYMASTER_REDIS_REST_URL, KEYMASTER_REDIS_REST_TOKEN and KEYMASTER_OWNER_SUBJECT.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "bootstrap-token":
		err = bootstrapToken(os.Args[2:])
	case "recover":
		err = recoverOwner(os.Args[2:])
	case "resources":
		err = resources(os.Args[2:])
	case "doctor":
		err = doctor(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "keymaster:", err)
		os.Exit(1)
	}
}

func outFlag(name string, args []string) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	out := fs.String("out", "", "file to write (must not exist)")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if *out == "" || fs.NArg() != 0 {
		return "", errors.New("--out FILE is required")
	}
	return filepath.Clean(*out), nil
}

// writeSecret creates the file exclusively, so an existing secret is never
// overwritten, and keeps it readable only by the current user.
func writeSecret(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func keygen(args []string) error {
	out, err := outFlag("keygen", args)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeSecret(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return err
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	digest := sha256.Sum256(pub)
	fmt.Printf("wrote %s\nKEYMASTER_SIGNING_KEY_ID=km-%s-%s\n", out, time.Now().UTC().Format("20060102"), hex.EncodeToString(digest[:4]))
	return nil
}

func bootstrapToken(args []string) error {
	out, err := outFlag("bootstrap-token", args)
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	if err := writeSecret(out, []byte(token)); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token))
	fmt.Printf("wrote %s\nKEYMASTER_BOOTSTRAP_TOKEN_HASH=%s\n", out, hex.EncodeToString(digest[:]))
	return nil
}
