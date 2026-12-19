package main

import (
	"fmt"
	"os"
	"time"

	"github.com/Varun0856/nocturn/internal/config"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/llm"
)

// configOverride is the file named with --config, if any.
var configOverride string

// configFilePath says which settings file to use, and whether the person
// chose it explicitly (so that a missing file is a mistake).
func configFilePath() (path string, explicit bool, err error) {
	if configOverride != "" {
		return configOverride, true, nil
	}
	return config.Path()
}

// settings is the loaded settings file plus where it came from.
type settings struct {
	file  config.File
	path  string
	found bool
}

func loadSettings() (settings, error) {
	path, explicit, err := configFilePath()
	if err != nil {
		return settings{}, err
	}
	f, found, err := config.Load(path)
	if err != nil {
		return settings{}, err
	}
	if explicit && !found {
		return settings{}, fmt.Errorf("settings file %s does not exist (create one with: nocturn config init)", path)
	}
	return settings{file: f, path: path, found: found}, nil
}

// detector turns the file's thresholds and ignore lists into detector settings.
func (s settings) detector() detector.Config {
	t := s.file.Thresholds
	cfg := detector.DefaultConfig()
	if t.CPUs > 0 {
		cfg.CPUs = t.CPUs
	}
	cfg.MemWarn, cfg.MemCrit = t.MemoryWarn, t.MemoryCrit
	cfg.DiskWarn, cfg.DiskCrit = t.DiskWarn, t.DiskCrit
	cfg.LoadWarn, cfg.LoadCrit = t.LoadWarn, t.LoadCrit
	cfg.InodeWarn, cfg.InodeCrit = t.InodesWarn, t.InodesCrit
	cfg.PSICPUWarn, cfg.PSICPUCrit = t.PressureCPUWarn, t.PressureCPUCrit
	cfg.PSIMemWarn, cfg.PSIMemCrit = t.PressureMemoryWarn, t.PressureMemoryCrit
	cfg.PSIIOWarn, cfg.PSIIOCrit = t.PressureIOWarn, t.PressureIOCrit
	cfg.ProcMemWarn, cfg.ProcMemCrit = t.ProcessMemoryWarn, t.ProcessMemoryCrit
	cfg.ZombieWarn, cfg.CloseWaitWarn, cfg.SynRecvWarn = t.Zombies, t.CloseWait, t.SynRecv
	cfg.KernelWindow = duration(t.KernelWindow)
	cfg.DiskFullWarn, cfg.DiskFullCrit = duration(t.DiskFullWarn), duration(t.DiskFullCrit)
	cfg.LeakGrowth, cfg.AnomalyZ = t.MemoryLeakGrowth, t.Anomaly
	cfg.IgnoreContainers = s.file.Ignore.Containers
	cfg.IgnoreUnits = s.file.Ignore.Units
	return cfg
}

// duration reads a setting that has already been validated.
func duration(s string) time.Duration {
	d, _ := config.ParseDuration(s)
	return d
}

func (s settings) refresh() time.Duration { return s.file.RefreshInterval() }

func (s settings) llm() (config.LLM, error) { return s.file.ResolveLLM() }

// llmConfigured reports whether a model has been named, in the file or the
// environment. Without one, explain is simply unavailable.
func (s settings) llmConfigured() bool {
	return s.file.LLM.Model != "" || os.Getenv(config.EnvLLMModel) != ""
}

// checkLLM validates the model settings the way explain would use them.
func (s settings) checkLLM() (string, error) {
	cfg, err := s.llm()
	if err != nil {
		return "", err
	}
	if _, err := llm.NewOllama(llm.OllamaConfig{BaseURL: cfg.URL, Model: cfg.Model, AllowRemote: cfg.AllowRemote}); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s at %s", cfg.Model, cfg.URL), nil
}
