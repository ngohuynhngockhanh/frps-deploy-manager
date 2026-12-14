package ssh

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"

	"github.com/pkg/sftp"
)

// withSFTP opens an SFTP subsystem and runs fn against it.
func (c *Client) withSFTP(fn func(*sftp.Client) error) error {
	if c == nil || c.ssh == nil {
		return errors.New("ssh client is closed")
	}
	sc, err := sftp.NewClient(c.ssh)
	if err != nil {
		return fmt.Errorf("open sftp: %w", err)
	}
	defer sc.Close()
	return fn(sc)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func atomicRename(sc *sftp.Client, tmp, remotePath string) error {
	err := sc.PosixRename(tmp, remotePath)
	if err == nil {
		return nil
	}
	var se *sftp.StatusError
	if errors.Is(err, sftp.ErrSSHFxOpUnsupported) || (errors.As(err, &se) && se.FxCode() == sftp.ErrSSHFxOpUnsupported) {
		return sc.Rename(tmp, remotePath)
	}
	return err
}

// MkdirAll creates a remote directory tree.
func (c *Client) MkdirAll(dir string) error {
	return c.withSFTP(func(sc *sftp.Client) error { return sc.MkdirAll(dir) })
}

// WriteFile writes data to remotePath atomically with the given mode (parent
// dirs created). It creates a unique temp file with 0600 permissions before
// writing bytes, adjusts mode if needed, closes, and atomically renames into
// place.
func (c *Client) WriteFile(remotePath string, data []byte, mode os.FileMode) error {
	return c.withSFTP(func(sc *sftp.Client) error {
		if err := sc.MkdirAll(path.Dir(remotePath)); err != nil {
			return err
		}
		tmp := remotePath + ".tmp." + randHex(6)
		f, err := sc.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = sc.Remove(tmp)
			}
		}()
		if err := sc.Chmod(tmp, 0o600); err != nil {
			_ = f.Close()
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return err
		}
		if mode != 0o600 {
			if err := sc.Chmod(tmp, mode); err != nil {
				_ = f.Close()
				return err
			}
		}
		if err := f.Close(); err != nil {
			return err
		}
		if err := atomicRename(sc, tmp, remotePath); err != nil {
			return err
		}
		committed = true
		return nil
	})
}

// ReadFile reads a remote file's contents.
func (c *Client) ReadFile(remotePath string) ([]byte, error) {
	var out []byte
	err := c.withSFTP(func(sc *sftp.Client) error {
		f, err := sc.Open(remotePath)
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(f)
		out = b
		return err
	})
	return out, err
}

// UploadFile copies a local file to remotePath with mode, atomically: it writes
// to a unique temp file, sets mode, closes, and performs PosixRename without
// removing remotePath beforehand, avoiding "text file busy" or deletion on
// failure.
func (c *Client) UploadFile(localPath, remotePath string, mode os.FileMode) error {
	src, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer src.Close()
	return c.withSFTP(func(sc *sftp.Client) error {
		if err := sc.MkdirAll(path.Dir(remotePath)); err != nil {
			return err
		}
		tmp := remotePath + ".tmp." + randHex(6)
		dst, err := sc.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = sc.Remove(tmp)
			}
		}()
		if err := sc.Chmod(tmp, 0o600); err != nil {
			_ = dst.Close()
			return err
		}
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.Close()
			return err
		}
		if mode != 0o600 {
			if err := sc.Chmod(tmp, mode); err != nil {
				_ = dst.Close()
				return err
			}
		}
		if err := dst.Close(); err != nil {
			return err
		}
		if err := atomicRename(sc, tmp, remotePath); err != nil {
			return err
		}
		committed = true
		return nil
	})
}

// Exists reports whether a remote path exists.
func (c *Client) Exists(remotePath string) (bool, error) {
	var exists bool
	err := c.withSFTP(func(sc *sftp.Client) error {
		_, statErr := sc.Stat(remotePath)
		if statErr == nil {
			exists = true
			return nil
		}
		if os.IsNotExist(statErr) {
			return nil
		}
		return statErr
	})
	return exists, err
}
