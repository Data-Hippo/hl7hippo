package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/esequiel378/hl7"
)

type Result struct {
	Workload   string  `json:"workload"`
	Library    string  `json:"library"`
	Language   string  `json:"language"`
	Messages   int     `json:"messages"`
	Bytes      int     `json:"bytes"`
	Seconds    float64 `json:"seconds"`
	MBPerSec   float64 `json:"mb_per_sec"`
	MsgsPerSec float64 `json:"msgs_per_sec"`
	UsPerMsg   float64 `json:"us_per_msg"`
	Note       string  `json:"note"`
}

func splitMessages(raw []byte) [][]byte {
	var out [][]byte
	idx := 0
	for idx < len(raw) {
		pos := bytes.Index(raw[idx:], []byte("MSH|"))
		if pos < 0 {
			break
		}
		start := idx + pos
		next := bytes.Index(raw[start+4:], []byte("\nMSH|"))
		var end int
		if next < 0 {
			end = len(raw)
		} else {
			end = start + 4 + next
		}
		chunk := bytes.TrimSpace(raw[start:end])
		if len(chunk) > 0 {
			out = append(out, chunk)
		}
		idx = end
	}
	return out
}

func bench(name string, msgs [][]byte, fn func() int) Result {
	// Warmup
	_ = fn()
	best := time.Duration(1<<62 - 1)
	checksum := 0
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		checksum = fn()
		dt := time.Since(t0)
		if dt < best {
			best = dt
		}
	}
	totalBytes := 0
	for _, m := range msgs {
		totalBytes += len(m)
	}
	secs := best.Seconds()
	mbPerSec := (float64(totalBytes) / (1024.0 * 1024.0)) / secs
	msgsPerSec := float64(len(msgs)) / secs
	usPerMsg := (secs * 1e6) / float64(len(msgs))
	fmt.Printf("  [%-24s] %-30s %9.2f MiB/s | %11.1f msg/s | %8.2f us/msg (chk=%d)\n",
		name, "esequiel378/hl7", mbPerSec, msgsPerSec, usPerMsg, checksum)
	return Result{
		Workload:   name,
		Library:    "esequiel378/hl7",
		Language:   "Go",
		Messages:   len(msgs),
		Bytes:      totalBytes,
		Seconds:    secs,
		MBPerSec:   mbPerSec,
		MsgsPerSec: msgsPerSec,
		UsPerMsg:   usPerMsg,
		Note:       fmt.Sprintf("checksum=%d", checksum),
	}
}

func getGenericField(msg *hl7.GenericMessage, segName string, fieldIdx int, compIdx int) string {
	for i := range msg.Segments {
		seg := &msg.Segments[i]
		if seg.Name != segName {
			continue
		}
		for j := range seg.Fields {
			f := &seg.Fields[j]
			if f.Index != fieldIdx {
				continue
			}
			if compIdx == 0 {
				if len(f.Repeats) > 0 {
					return f.Repeats[0].Value
				}
				return f.Value
			}
			comps := f.Components
			if len(f.Repeats) > 0 {
				comps = f.Repeats[0].Components
			}
			for k := range comps {
				if comps[k].Index == compIdx {
					return comps[k].Value
				}
			}
			if compIdx == 1 {
				if len(f.Repeats) > 0 {
					return f.Repeats[0].Value
				}
				return f.Value
			}
			return ""
		}
		return ""
	}
	return ""
}

func main() {
	dataDir := filepath.Join("..", "data")
	resultsDir := filepath.Join("..", "results")
	_ = os.MkdirAll(resultsDir, 0o755)

	fmt.Printf("Go %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	var results []Result

	for _, item := range [][2]string{
		{"small_adt_parse", "small_adt.hl7"},
		{"medium_oru_parse", "medium_oru.hl7"},
		{"large_oru_parse", "large_oru.hl7"},
	} {
		raw, err := os.ReadFile(filepath.Join(dataDir, item[1]))
		if err != nil {
			panic(err)
		}
		msgs := splitMessages(raw)
		res := bench(item[0], msgs, func() int {
			c := 0
			for _, m := range msgs {
				msg, err := hl7.ParseGeneric(m)
				if err == nil && msg != nil {
					c += len(msg.Segments)
				}
			}
			return c
		})
		results = append(results, res)

		if item[0] == "medium_oru_parse" {
			extRes := bench("medium_oru_extract", msgs, func() int {
				c := 0
				for _, m := range msgs {
					msg, err := hl7.ParseGeneric(m)
					if err != nil || msg == nil {
						continue
					}
					c += len(getGenericField(msg, "MSH", 9, 1))
					c += len(getGenericField(msg, "MSH", 10, 0))
					c += len(getGenericField(msg, "PID", 3, 1))
					c += len(getGenericField(msg, "PID", 5, 1))
					c += len(getGenericField(msg, "PV1", 19, 0))
					c += len(getGenericField(msg, "OBX", 5, 0))
				}
				return c
			})
			results = append(results, extRes)
		}
	}

	payload := map[string]any{
		"go_version": runtime.Version(),
		"results":    results,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	_ = os.WriteFile(filepath.Join(resultsDir, "go.json"), b, 0o644)
}
