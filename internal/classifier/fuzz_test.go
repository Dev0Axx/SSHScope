package classifier

import "testing"

func FuzzClassify(f *testing.F) {
	f.Add("id", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
	f.Add("config", []byte("Host test\n"))
	f.Add("key.pub", []byte("ssh-ed25519 AQID"))
	f.Fuzz(func(t *testing.T, name string, input []byte) {
		if len(name) > 4096 || len(input) > 8<<10 {
			t.Skip()
		}
		result := Classify(name, input)
		switch result.Type {
		case PrivateKey, PublicKey, Certificate, SSHConfig, KnownHosts, AuthorizedKeys, Unknown:
		default:
			t.Fatal("unknown classification state")
		}
	})
}
