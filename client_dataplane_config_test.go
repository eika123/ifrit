package ifrit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/eika123/ifrit/comm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveConfig_DataPlaneDefaultsYAMLOverrideAndSanitize(t *testing.T) {
	yamlContent := `
ca_addr: "127.0.0.1:8321"
data_plane_max_msg_bytes: 8388608
data_plane_stream_window_bytes: 2097152
data_plane_conn_window_bytes: 4194304
data_plane_max_streams_per_conn: 256
`
	cfgFile := filepath.Join(t.TempDir(), "ifrit_config.yaml")
	require.NoError(t, os.WriteFile(cfgFile, []byte(yamlContent), 0o600))
	t.Setenv("IFRIT_CONFIG", cfgFile)

	// 1. YAML values load cleanly.
	resolved, err := resolveConfig(&Config{})
	require.NoError(t, err)
	assert.Equal(t, comm.DataPlaneDefaults{
		MaxMsgBytes:       8388608,
		StreamWindowBytes: 2097152,
		ConnWindowBytes:   4194304,
		MaxStreamsPerConn: 256,
	}, resolved.dataPlaneDefaults)

	// 2. Programmatic Config.DataPlaneDefaults overrides YAML and clamps negatives safely to 0.
	resolvedOverride, err := resolveConfig(&Config{
		DataPlaneDefaults: &comm.DataPlaneDefaults{
			MaxMsgBytes:       16 * 1024 * 1024,
			StreamWindowBytes: -100,
			ConnWindowBytes:   -50,
			MaxStreamsPerConn: 512,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, comm.DataPlaneDefaults{
		MaxMsgBytes:       16 * 1024 * 1024,
		StreamWindowBytes: 0,
		ConnWindowBytes:   0,
		MaxStreamsPerConn: 512,
	}, resolvedOverride.dataPlaneDefaults)

	// 3. Negative values in YAML are also clamped safely to 0.
	negYAML := `
ca_addr: "127.0.0.1:8321"
data_plane_max_msg_bytes: -1
data_plane_stream_window_bytes: -2
data_plane_conn_window_bytes: -3
`
	negFile := filepath.Join(t.TempDir(), "neg_config.yaml")
	require.NoError(t, os.WriteFile(negFile, []byte(negYAML), 0o600))
	t.Setenv("IFRIT_CONFIG", negFile)

	resolvedNeg, err := resolveConfig(&Config{})
	require.NoError(t, err)
	assert.Equal(t, comm.DataPlaneDefaults{}, resolvedNeg.dataPlaneDefaults)
}
