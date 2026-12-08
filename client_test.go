package ifrit

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/eika123/ifrit/crypto/cauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClient_ItemCodecExport(t *testing.T) {
	codec := DefaultItemCodec[string]()
	require.NotNil(t, codec)

	encoded, err := codec.Encode("test-payload")
	require.NoError(t, err)

	decoded, err := codec.Decode(encoded)
	require.NoError(t, err)
	assert.Equal(t, "test-payload", decoded)
}

func TestClient_RegisterDataStoreNilClient(t *testing.T) {
	hasher := MustDefaultHasher[string]()
	store, err := NewReconcilableStore(hasher)
	require.NoError(t, err)

	// Guard against nil client or nil node
	assert.NotPanics(t, func() {
		RegisterDataStore(nil, store)
	})

	assert.NotPanics(t, func() {
		RegisterDataStoreWithCodec(nil, store, DefaultItemCodec[string]())
	})
}

func TestConfigSearchPaths(t *testing.T) {
	assert.Equal(t, []string{"/var/tmp", "./config", "."}, configSearchPaths(""))
	assert.Equal(t, []string{"/var/tmp", "./config", "."}, configSearchPaths("   "))

	sep := string(filepath.ListSeparator)
	assert.Equal(t, []string{"./config", ".", "/var/tmp"}, configSearchPaths("./config"+sep+"."+sep+"/var/tmp"))
	assert.Equal(t, []string{"./custom", "/opt/ifrit"}, configSearchPaths(" ./custom "+sep+sep+" /opt/ifrit "))
	assert.Equal(t, []string{"/var/tmp", "./config", "."}, configSearchPaths(sep+sep))
}

func TestResolveConfig_SearchOrderAndOverride(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dirA, "ifrit_config.yaml"), []byte("ca_addr: \"node-a:8321\"\n"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dirB, "ifrit_config.yaml"), []byte("ca_addr: \"node-b:8321\"\n"), 0644))

	t.Setenv("IFRIT_CONFIG", "")
	t.Setenv("IFRIT_CONFIG_PATHS", dirA+string(filepath.ListSeparator)+dirB)
	res, err := resolveConfig(&Config{})
	require.NoError(t, err)
	assert.Equal(t, "node-a:8321", res.caAddr)

	t.Setenv("IFRIT_CONFIG_PATHS", dirB+string(filepath.ListSeparator)+dirA)
	res, err = resolveConfig(&Config{})
	require.NoError(t, err)
	assert.Equal(t, "node-b:8321", res.caAddr)

	explicitCfg := filepath.Join(t.TempDir(), "custom.yaml")
	require.NoError(t, os.WriteFile(explicitCfg, []byte("ca_addr: \"explicit:8321\"\n"), 0644))
	t.Setenv("IFRIT_CONFIG", explicitCfg)
	res, err = resolveConfig(&Config{})
	require.NoError(t, err)
	assert.Equal(t, "explicit:8321", res.caAddr)

	// Explicit Config.CAAddr overrides YAML file.
	res, err = resolveConfig(&Config{CAAddr: "programmatic:9999"})
	require.NoError(t, err)
	assert.Equal(t, "programmatic:9999", res.caAddr)
}

func TestResolveConfig_PureGoWithoutYAML(t *testing.T) {
	emptyDir := t.TempDir()
	t.Setenv("IFRIT_CONFIG", "")
	t.Setenv("IFRIT_CONFIG_PATHS", emptyDir)

	// Without YAML and without CAAddr, resolveConfig returns an error.
	_, err := resolveConfig(&Config{})
	require.Error(t, err)

	// With CAAddr set directly on Config, no YAML file is required.
	noComp := false
	res, err := resolveConfig(&Config{
		CAAddr:                 "127.0.0.1:8321",
		GossipInterval:         3 * time.Second,
		ReconciliationStrategy: "naive",
		UseCompression:         &noComp,
	})
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:8321", res.caAddr)
	assert.Equal(t, 3*time.Second, res.nodeOpts.GossipInterval)
	assert.Equal(t, "naive", res.nodeOpts.ReconciliationStrategy)
	assert.False(t, res.useCompression)
}

func TestNewClient_ValidationAndErrors(t *testing.T) {
	t.Run("nil config", func(t *testing.T) {
		c, err := NewClient(nil)
		assert.Nil(t, c)
		assert.ErrorIs(t, err, errNoConfig)
	})

	t.Run("missing CAAddr and config file", func(t *testing.T) {
		t.Setenv("IFRIT_CONFIG_PATHS", t.TempDir())
		c, err := NewClient(&Config{})
		assert.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("invalid UDP port", func(t *testing.T) {
		c, err := NewClient(&Config{
			CAAddr:   "127.0.0.1:8321",
			Hostname: "127.0.0.1",
			UDPPort:  -1,
		})
		assert.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("occupied TCP port closes UDP conn and errors", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer l.Close()

		tcpPort := l.Addr().(*net.TCPAddr).Port
		c, err := NewClient(&Config{
			CAAddr:   "127.0.0.1:8321",
			Hostname: "127.0.0.1",
			TCPPort:  tcpPort,
			UDPPort:  0,
		})
		assert.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("explicit tcpAddr >= udpAddr fails port ordering check", func(t *testing.T) {
		// Pick two free ports where TCPPort > UDPPort.
		udpL, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		udpPort := udpL.LocalAddr().(*net.UDPAddr).Port
		udpL.Close()

		tcpL, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		tcpPort := tcpL.Addr().(*net.TCPAddr).Port
		tcpL.Close()

		if tcpPort <= udpPort {
			// Swap so TCPPort > UDPPort.
			tcpPort, udpPort = udpPort, tcpPort
		}
		if tcpPort == udpPort {
			t.Skip("ephemeral ports happened to be equal")
		}

		c, err := NewClient(&Config{
			CAAddr:   "127.0.0.1:8321",
			Hostname: "127.0.0.1",
			TCPPort:  tcpPort,
			UDPPort:  udpPort,
		})
		assert.Nil(t, c)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "lexicographically smaller")
	})

	t.Run("load missing identity fails", func(t *testing.T) {
		c, err := NewClient(&Config{
			CAAddr:   "127.0.0.1:8321",
			Hostname: "127.0.0.1",
			CertPath: t.TempDir(),
			New:      false,
		})
		assert.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("new identity with unreachable CA fails", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		closedCAAddr := l.Addr().String()
		l.Close()

		c, err := NewClient(&Config{
			CAAddr:   closedCAAddr,
			Hostname: "127.0.0.1",
			CertPath: t.TempDir(),
			New:      true,
		})
		assert.Nil(t, c)
		require.Error(t, err)
	})
}

func TestNewClient_HappyPath(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	ca, err := cauth.NewCa(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, ca.NewGroup(2, 0))
	go func() {
		_ = ca.Start("127.0.0.1", strconv.Itoa(port))
	}()
	defer ca.Shutdown()

	caAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", caAddr, 50*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, 2*time.Second, 10*time.Millisecond)

	c, err := NewClient(&Config{
		CAAddr:                 caAddr,
		Hostname:               "127.0.0.1",
		CertPath:               t.TempDir(),
		New:                    true,
		ReconciliationStrategy: "naive",
	})
	require.NoError(t, err)
	require.NotNil(t, c)
	defer c.Stop()

	assert.Equal(t, "naive", c.strategy)
	assert.NotNil(t, c.node)
	assert.NotNil(t, c.identity)
}
