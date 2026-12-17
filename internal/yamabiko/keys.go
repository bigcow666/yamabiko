// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"fmt"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
)

// Deriving a key from a password takes 64 MiB by design (crypto.DerivePSK),
// which is more than some places a client runs in are allowed: a phone's VPN
// service is stopped by the system well below that. A program made of two
// parts derives the keys where memory is to be had (DeriveKeys) and hands
// them to the part that runs the tunnel (PrimeKeys), which then derives none.

// DeriveKeys derives the key of every password a configuration names -- its
// own and each node's -- and returns them by password.
func DeriveKeys(config []byte) (map[string][]byte, error) {
	doc, err := conf.Parse(config)
	if err != nil {
		return nil, err
	}
	nodes, err := nodesFromDoc(doc)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	add := func(password string) {
		if password != "" {
			out[password] = pskFor(password) // remembered: a password named twice is derived once
		}
	}
	add(configPassword(doc))
	for _, n := range nodes {
		add(n.Password)
	}
	return out, nil
}

// PrimeKeys takes keys derived elsewhere, by password: the passwords among
// them are not derived again in this process.
func PrimeKeys(keys map[string][]byte) error {
	for password, key := range keys {
		if len(key) != crypto.PSKSize {
			return fmt.Errorf("a key of %d bytes was given, not of %d", len(key), crypto.PSKSize)
		}
		if password == "" {
			return fmt.Errorf("a key was given for no password")
		}
	}
	derived.Lock()
	defer derived.Unlock()
	for password, key := range keys {
		derived.keys[password] = append([]byte(nil), key...)
	}
	return nil
}
