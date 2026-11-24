package config

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/brandonmc21/uptight/internal/secrets"
)

// Interpolate returns a deep copy of cfg in which every ${secret:x} in the
// strings of Checks and Channels is expanded, plus the distinct secret values
// used. The input is not modified.
func Interpolate(cfg *Config, r secrets.Resolver) (*Config, []string, error) {
	return interpolate(cfg, r, func(Check) bool { return false })
}

// InterpolateCentral is Interpolate except that every AgentsOnly check is
// copied unexpanded and contributes no secret values: its secrets resolve
// on the probing agents. Server.apply uses it.
func InterpolateCentral(cfg *Config, r secrets.Resolver) (*Config, []string, error) {
	return interpolate(cfg, r, Check.AgentsOnly)
}

func interpolate(cfg *Config, r secrets.Resolver, skip func(Check) bool) (*Config, []string, error) {
	out := *cfg
	var errs []error
	seen := map[string]bool{}
	var values []string
	expand := func(s string) (string, error) {
		for _, name := range secrets.Refs(s) {
			if v, ok := r.Lookup(name); ok && !seen[v] {
				seen[v] = true
				values = append(values, v)
			}
		}
		return secrets.Expand(s, r)
	}

	out.Checks = make([]Check, len(cfg.Checks))
	for i := range cfg.Checks {
		var err error
		if skip(cfg.Checks[i]) {
			out.Checks[i], _ = copyExpand(cfg.Checks[i], func(s string) (string, error) { return s, nil })
			continue
		}
		out.Checks[i], err = copyExpand(cfg.Checks[i], expand)
		if err != nil {
			errs = append(errs, fmt.Errorf("check %q: %w", cfg.Checks[i].Name, err))
		}
	}
	out.Channels = make([]Channel, len(cfg.Channels))
	for i := range cfg.Channels {
		var err error
		out.Channels[i], err = copyExpand(cfg.Channels[i], expand)
		if err != nil {
			errs = append(errs, fmt.Errorf("channel %q: %w", cfg.Channels[i].Name, err))
		}
	}
	out.Sources = make([]Source, len(cfg.Sources))
	for i := range cfg.Sources {
		var err error
		out.Sources[i], err = copyExpand(cfg.Sources[i], expand)
		if err != nil {
			errs = append(errs, fmt.Errorf("source %q: %w", cfg.Sources[i].Name, err))
		}
	}
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}
	return &out, values, nil
}

func copyExpand[T any](v T, expand func(string) (string, error)) (T, error) {
	var errs []error
	res := walk(reflect.ValueOf(v), expand, &errs)
	return res.Interface().(T), errors.Join(errs...)
}

// walk returns a deep copy of v with every string expanded.
func walk(v reflect.Value, expand func(string) (string, error), errs *[]error) reflect.Value {
	switch v.Kind() {
	case reflect.String:
		s, err := expand(v.String())
		if err != nil {
			*errs = append(*errs, err)
			return v
		}
		n := reflect.New(v.Type()).Elem()
		n.SetString(s)
		return n
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		n := reflect.New(v.Type()).Elem()
		n.Set(walk(v.Elem(), expand, errs))
		return n
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		n := reflect.New(v.Type().Elem())
		n.Elem().Set(walk(v.Elem(), expand, errs))
		return n
	case reflect.Struct:
		n := reflect.New(v.Type()).Elem()
		n.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if n.Field(i).CanSet() {
				n.Field(i).Set(walk(v.Field(i), expand, errs))
			}
		}
		return n
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		n := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			n.Index(i).Set(walk(v.Index(i), expand, errs))
		}
		return n
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		n := reflect.MakeMapWithSize(v.Type(), v.Len())
		for it := v.MapRange(); it.Next(); {
			n.SetMapIndex(it.Key(), walk(it.Value(), expand, errs))
		}
		return n
	default:
		return v
	}
}
