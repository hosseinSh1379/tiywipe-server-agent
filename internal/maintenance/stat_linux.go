package maintenance

import (
	"os"
	"syscall"
)

func devOf(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev)
	}
	return 0
}

// allocated is the disk space a file occupies (sparse files count what is allocated, not their apparent size).
func allocated(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if a := st.Blocks * 512; a < fi.Size() {
			return a
		}
	}
	return fi.Size()
}
