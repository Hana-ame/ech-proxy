package main

import (
	"flag"
	"path/filepath"
	"strings"

	"github.com/Hana-ame/ech-proxy/echproxy"
)

func envBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// sanitizeDanglingModeArgs 容错处理用户误传空 -mode（例如 `.\ech.443.exe -mode -ip 4` 或 `-mode -4`）：
// 当 -mode / --mode 后紧跟另一个以 "-" 开头的 flag 或位于末尾时，自动剥离该悬空 -mode，避免吞掉后续 flag。
func sanitizeDanglingModeArgs(args []string) []string {
	if len(args) == 0 {
		return args
	}
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "-mode" || a == "--mode" {
			if i+1 >= len(args) || strings.HasPrefix(strings.TrimSpace(args[i+1]), "-") {
				continue
			}
		}
		out = append(out, args[i])
	}
	return out
}

func flagWasPassed(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func resolveLogDir(cmd CLICommand) string {
	if cmd.LogFile != "" {
		return filepath.Dir(cmd.LogFile)
	}
	if cmd.LogDir != "" {
		return cmd.LogDir
	}
	return echproxy.DefaultLogDir(resolveDataDir(cmd))
}

// resolveDataDir 返回生效的数据目录：显式 -data-dir 优先，否则用 echproxy 的默认探测结果。
// 本地 pac.txt 的自动探测候选（<dataDir>/pac.txt）与日志目录共用同一个 dataDir，保证两处口径一致。
func resolveDataDir(cmd CLICommand) string {
	if d := strings.TrimSpace(cmd.DataDir); d != "" {
		return d
	}
	d, _ := echproxy.DefaultDataDir()
	return d
}
