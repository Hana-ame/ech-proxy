//go:build windows

package main

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

func init() {
	autostartSupported = true
	autostartReadValue = readAutoStartRegistryValue
	autostartWriteValue = writeAutoStartRegistryValue
	autostartDeleteValue = deleteAutoStartRegistryValue
}

func readAutoStartRegistryValue() (string, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, autoStartRegPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer k.Close()

	val, _, err := k.GetStringValue(autoStartValueName)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return val, nil
}

func writeAutoStartRegistryValue(val string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, autoStartRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(autoStartValueName, val)
}

func deleteAutoStartRegistryValue() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, autoStartRegPath, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()

	if err := k.DeleteValue(autoStartValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}
