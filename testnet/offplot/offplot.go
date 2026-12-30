// Simple tool to parse the output of Meinberg's Service Daemon mbgsvcd and plot
// the recorded offset values over time.
//
// Example command to get input data: mbgsvcd -f -Q -s 1
//
// See also:
// - https://kb.meinbergglobal.com/kb/driver_software/command_line_tools_mbgtools#mbgsvcd
// - https://git.meinbergglobal.com/drivers/mbgtools-lx.git/tree/mbgsvcd/mbgsvcd.c
// - https://www.meinbergglobal.com/english/sw/#linux

package main

import (
	"bufio"
	"encoding/csv"
	"flag"
	"fmt"
	"image/color"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gonum.org/v1/plot"
	"gonum.org/v1/plot/plotter"
	"gonum.org/v1/plot/vg"
	"gonum.org/v1/plot/vg/draw"
	"gonum.org/v1/plot/vg/vgimg"
	"gonum.org/v1/plot/vg/vgpdf"
)

func main() {
	var limit, lmin, lmax float64
	var png bool
	flag.Float64Var(&limit, "l", 0.0, "limit")
	flag.Float64Var(&lmin, "min", 0.0, "minimum")
	flag.Float64Var(&lmax, "max", 0.0, "maximum")
	flag.BoolVar(&png, "png", false, "write PNG instead of PDF")
	var marks []time.Time
	flag.Func("mark", "draw a red vertical line at an RFC 3339 time (repeatable)", func(s string) error {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return err
		}
		marks = append(marks, t)
		return nil
	})
	flag.Parse()

	var limitSet bool
	var minSet bool
	var maxSet bool
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "l":
			limitSet = true
		case "min":
			minSet = true
		case "max":
			maxSet = true
		}
	})
	if limitSet && (minSet || maxSet) {
		log.Fatal("flags -l and -min/-max are mutually exclusive")
	}
	if minSet != maxSet {
		log.Fatal("flags -min and -max must be provided together")
	}
	if minSet && lmin > lmax {
		log.Fatal("flag -min must not be greater than -max")
	}

	fn0 := flag.Arg(0)
	f0, err := os.Open(fn0)
	if err != nil {
		log.Fatalf("failed to open file: '%s', %s", fn0, err)
	}
	defer f0.Close()

	n := 0
	var t0 time.Time
	var data plotter.XYs

	s := bufio.NewScanner(f0)
	for s.Scan() {
		l := s.Text()
		ts := strings.Fields(l)
		var ok bool
		var t time.Time
		var off float64
		if i := slices.Index(ts, "GNS181PEX:"); i != -1 && len(ts)-i > 5 {
			x := ts[i+1] + "T" + ts[i+2] + "Z"
			t, err = time.Parse(time.RFC3339, x)
			if err == nil {
				y := ts[i+5]
				if len(y) != 0 && y[len(y)-1] == ',' {
					y = y[:len(y)-1]
				}
				off, err = strconv.ParseFloat(y, 64)
				if err != nil {
					log.Fatalf("failed to parse offset on line: %s, %s", l, err)
				}
				ok = true
				n++
			}
		} else if len(ts) > 4 &&
			strings.HasPrefix(ts[0], "phc2sys[") &&
			strings.HasSuffix(ts[0], "]:") {
			x := ts[0]
			x, _ = strings.CutPrefix(x, "phc2sys[")
			x, _ = strings.CutSuffix(x, "]:")
			seconds, err := strconv.ParseFloat(x, 64)
			if err != nil {
				log.Fatalf("failed to parse timestamp on line: %s, %s", l, err)
			}
			secs := int64(seconds)
			nsecs := int64((seconds - float64(secs)) * 1e9)
			t = time.Unix(secs, nsecs).UTC()
			y, err := strconv.ParseInt(ts[4], 10, 64)
			if err != nil {
				log.Fatalf("failed to parse offset on line: %s, %s", l, err)
			}
			off = float64(y) / 1e9
			ok = true
			n++
		} else if strings.Contains(l, `msg="NTL CTS offset"`) {
			var found bool
			var x string
			found = false
			for _, t := range ts {
				if v, ok := strings.CutPrefix(t, "time="); ok {
					x = v
					found = true
					break
				}
			}
			if !found {
				log.Fatalf("timestamp missing on line: %s", l)
			}
			t, err = time.Parse(time.RFC3339, x)
			if err != nil {
				log.Fatalf("failed to parse timestamp on line: %s, %s", l, err)
			}
			var y string
			found = false
			for _, t := range ts {
				if v, ok := strings.CutPrefix(t, "offset="); ok {
					y = v
					found = true
					break
				}
			}
			if !found {
				log.Fatalf("offset missing on line: %s", l)
			}
			off, err = strconv.ParseFloat(y, 64)
			if err != nil {
				log.Fatalf("failed to parse offset on line: %s, %s", l, err)
			}
			ok = true
			n++
		} else if len(ts) > 0 {
			r := csv.NewReader(strings.NewReader(ts[len(ts)-1]))
			rs, err := r.ReadAll()
			if err == nil && len(rs) == 1 && len(rs[0]) == 3 {
				t, err = time.Parse(time.RFC3339, rs[0][0])
				if err == nil {
					off, err = strconv.ParseFloat(rs[0][1], 64)
					if err == nil {
						_, err = strconv.ParseBool(rs[0][2])
						if err == nil {
							ok = true
							n++
						}
					}
				}
			}
		}
		if ok {
			if n == 1 {
				t0 = t
			}
			data = append(data, plotter.XY{
				X: float64(t.Unix() - t0.Unix()),
				Y: off,
			})
		}
	}
	if err := s.Err(); err != nil {
		log.Fatalf("error during scan: %s", err)
	}

	if len(data) != 0 {
		ys := make([]float64, len(data))
		var sum float64
		for i, d := range data {
			ys[i] = d.Y
			sum += d.Y
		}
		mean := sum / float64(len(ys))
		var ss float64
		for _, y := range ys {
			ss += (y - mean) * (y - mean)
		}
		sd := math.Sqrt(ss / float64(len(ys))) // population standard deviation
		slices.Sort(ys)
		median := ys[len(ys)/2]
		if len(ys)%2 == 0 {
			median = (ys[len(ys)/2-1] + ys[len(ys)/2]) / 2
		}
		fmt.Printf("%s: n=%d, mean ± sd = %+.3f ± %.3f µs, median = %+.3f µs, min = %+.3f µs, max = %+.3f µs\n",
			fn0, len(ys), mean*1e6, sd*1e6, median*1e6, ys[0]*1e6, ys[len(ys)-1]*1e6)
	}

	p := plot.New()
	p.X.Label.Text = "Time [s]"
	p.X.Label.Padding = vg.Points(5)
	p.Y.Label.Text = "Offset [s]"
	p.Y.Label.Padding = vg.Points(5)

	p.Add(plotter.NewGrid())

	// line, err := plotter.NewLine(data)
	// if err != nil {
	// 	log.Fatalf("error during plot: %s", err)
	// }
	// p.Add(line)
	scatter, err := plotter.NewScatter(data)
	if err != nil {
		log.Fatalf("error during plot: %s", err)
	}
	scatter.GlyphStyle.Radius = vg.Points(0.01)
	p.Add(scatter)

	if limitSet {
		p.Y.Max = math.Abs(limit)
		p.Y.Min = -math.Abs(limit)
	} else if minSet {
		p.Y.Min = lmin
		p.Y.Max = lmax
	}

	for _, m := range marks {
		x := float64(m.Unix() - t0.Unix())
		line, err := plotter.NewLine(plotter.XYs{{X: x, Y: p.Y.Min}, {X: x, Y: p.Y.Max}})
		if err != nil {
			log.Fatalf("error during plot: %s", err)
		}
		line.Color = color.RGBA{R: 255, A: 255}
		p.Add(line)
	}

	var c interface {
		vg.CanvasSizer
		io.WriterTo
	}
	fext1 := ".pdf"
	if png {
		c = vgimg.PngCanvas{Canvas: vgimg.NewWith(
			vgimg.UseWH(8.5*vg.Inch, 1.75*vg.Inch), vgimg.UseDPI(192))}
		fext1 = ".png"
	} else {
		pc := vgpdf.New(8.5*vg.Inch, 1.75*vg.Inch)
		pc.EmbedFonts(true)
		c = pc
	}
	dc := draw.New(c)
	dc = draw.Crop(dc, 1*vg.Millimeter, -1*vg.Millimeter, 1*vg.Millimeter, -1*vg.Millimeter)

	p.Draw(dc)

	fext := filepath.Ext(fn0)
	fn1 := fn0[:len(fn0)-len(fext)] + fext1
	f1, err := os.Create(fn1)
	if err != nil {
		log.Fatalf("failed to create file: %s, %s", fn1, err)
	}
	defer f1.Close()
	_, err = c.WriteTo(f1)
	if err != nil {
		log.Fatalf("failed to write file: %s, %s", fn1, err)
	}
}
