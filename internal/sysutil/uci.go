package sysutil

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

type UCI struct {
	mu sync.Mutex
}

func NewUCI() *UCI {
	return &UCI{}
}

func (u *UCI) Get(config, section, option string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := exec.Command("uci", "-q", "get", fmt.Sprintf("%s.%s.%s", config, section, option)).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (u *UCI) Set(config, section, option, value string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	target := fmt.Sprintf("%s.%s.%s=%s", config, section, option, value)
	if option == "" {
		target = fmt.Sprintf("%s.%s=%s", config, section, value)
	}

	return exec.Command("uci", "set", target).Run()
}

func (u *UCI) Commit(config string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	return exec.Command("uci", "commit", config).Run()
}

func (u *UCI) Delete(config, section, option string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	path := fmt.Sprintf("%s.%s.%s", config, section, option)
	if option == "" {
		path = fmt.Sprintf("%s.%s", config, section)
	}

	return exec.Command("uci", "delete", path).Run()
}

func (u *UCI) Add(config, sectionType string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := exec.Command("uci", "add", config, sectionType).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (u *UCI) AddList(config, section, option, value string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	return exec.Command("uci", "add_list", fmt.Sprintf("%s.%s.%s=%s", config, section, option, value)).Run()
}

func (u *UCI) DelList(config, section, option, value string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	return exec.Command("uci", "del_list", fmt.Sprintf("%s.%s.%s=%s", config, section, option, value)).Run()
}

func (u *UCI) Show(config string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := exec.Command("uci", "show", config).Output()
	return string(out), err
}

func (u *UCI) SetList(config, section, option string, values []string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	// First delete existing list
	_ = exec.Command("uci", "delete", fmt.Sprintf("%s.%s.%s", config, section, option)).Run()

	for _, v := range values {
		err := exec.Command("uci", "add_list", fmt.Sprintf("%s.%s.%s=%s", config, section, option, v)).Run()
		if err != nil {
			return err
		}
	}
	return nil
}

func (u *UCI) GetSections(config, sectionType string) ([]string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := exec.Command("uci", "show", config).Output()
	if err != nil {
		return nil, err
	}

	var sections []string
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		if strings.Contains(line, "="+sectionType) {
			parts := strings.Split(line, ".")
			if len(parts) >= 2 {
				namePart := strings.Split(parts[1], "=")
				sections = append(sections, namePart[0])
			}
		}
	}
	return sections, nil
}

func (u *UCI) GetList(config, section, option string) ([]string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	out, err := exec.Command("uci", "-q", "get", fmt.Sprintf("%s.%s.%s", config, section, option)).Output()
	if err != nil {
		return nil, err
	}

	return strings.Fields(string(out)), nil
}
