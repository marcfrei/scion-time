package sync

import (
	"math"
	"testing"
	"time"
)

type testClock struct {
	freq  float64
	steps []time.Duration
	onSet func()
}

func (c *testClock) MaxFrequency() float64 { return 500e-6 }
func (c *testClock) Frequency() float64    { return c.freq }
func (c *testClock) Step(d time.Duration)  { c.steps = append(c.steps, d) }
func (c *testClock) SetFrequency(f float64) {
	c.freq = f
	if c.onSet != nil {
		c.onSet()
	}
}

func TestStepRestoresLearnedFrequency(t *testing.T) {
	clk := &testClock{freq: 10e-6}
	c := PIController{Clock: clk, KP: 0.2, KI: 0.05, StepThreshold: PIControllerDefaultStepThreshold}
	c.Do(time.Millisecond)
	c.Do(time.Second)
	if len(clk.steps) != 1 || clk.steps[0] != time.Second || math.Abs(clk.freq-20e-6) > 1e-15 {
		t.Fatalf("steps %v, frequency %v, want 1 s and 20 ppm", clk.steps, clk.freq)
	}
}

func TestSlewLearnsFromLimitedFrequency(t *testing.T) {
	clk := &testClock{}
	c := PIController{Clock: clk, KP: 0.0025, KI: 0.001}
	c.Do(time.Second)
	if clk.steps != nil || clk.freq != clk.MaxFrequency() {
		t.Fatalf("steps %v, frequency %v, want slew at 500 ppm", clk.steps, clk.freq)
	}
	c.Do(0)
	if want := clk.MaxFrequency() * c.KI; math.Abs(clk.freq-want) > 1e-15 {
		t.Fatalf("learned frequency = %v, want %v", clk.freq, want)
	}
}
