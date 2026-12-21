package launchdplist

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ADR-0103
const MaxBytes = 64 << 10

const maxDepth = 16

// ADR-0103
type Job struct {
	Label            string
	UserName         string
	GroupName        string
	ProgramArguments []string
}

func (j Job) ArgumentAfter(flag string) (string, bool) {
	value, found := "", false
	for index, argument := range j.ProgramArguments {
		if argument != flag {
			continue
		}
		if found || index+1 >= len(j.ProgramArguments) {
			return "", false
		}
		value, found = j.ProgramArguments[index+1], true
	}
	return value, found
}

// ADR-0103
func Parse(raw []byte) (Job, error) {
	if len(raw) > MaxBytes {
		return Job{}, fmt.Errorf("property list exceeds %d bytes", MaxBytes)
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	decoder.Strict = true
	start, err := nextElement(decoder)
	if err != nil {
		return Job{}, err
	}
	if start.Name.Local != "plist" || start.Name.Space != "" {
		return Job{}, fmt.Errorf("property list root is <%s>, want <plist>", start.Name.Local)
	}
	dict, err := nextElement(decoder)
	if err != nil {
		return Job{}, err
	}
	if dict.Name.Local != "dict" {
		return Job{}, fmt.Errorf("property list value is <%s>, want <dict>", dict.Name.Local)
	}
	job, err := parseJob(decoder)
	if err != nil {
		return Job{}, err
	}
	if err := expectEnd(decoder, "plist"); err != nil {
		return Job{}, err
	}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return job, nil
		}
		if err != nil {
			return Job{}, fmt.Errorf("parse property list: %w", err)
		}
		if text, isText := token.(xml.CharData); isText && len(bytes.TrimSpace(text)) == 0 {
			continue
		}
		if !ignorable(token) {
			return Job{}, errors.New("property list has content after </plist>")
		}
	}
}

func parseJob(decoder *xml.Decoder) (Job, error) {
	var job Job
	seen := map[string]bool{}
	for {
		key, done, err := nextKey(decoder)
		if err != nil {
			return Job{}, err
		}
		if done {
			return job, nil
		}
		if seen[key] {
			return Job{}, fmt.Errorf("property list repeats the key %q", key)
		}
		seen[key] = true
		value, err := nextElement(decoder)
		if err != nil {
			return Job{}, err
		}
		switch key {
		case "Label", "UserName", "GroupName":
			if value.Name.Local != "string" {
				return Job{}, fmt.Errorf("property list key %q is <%s>, want <string>", key, value.Name.Local)
			}
			text, err := readText(decoder, "string")
			if err != nil {
				return Job{}, err
			}
			switch key {
			case "Label":
				job.Label = text
			case "UserName":
				job.UserName = text
			default:
				job.GroupName = text
			}
		case "ProgramArguments":
			if value.Name.Local != "array" {
				return Job{}, fmt.Errorf("property list key %q is <%s>, want <array>", key, value.Name.Local)
			}
			arguments, err := readStringArray(decoder)
			if err != nil {
				return Job{}, err
			}
			job.ProgramArguments = arguments
		default:
			if err := skipValue(decoder, value, 1); err != nil {
				return Job{}, err
			}
		}
	}
}

func nextKey(decoder *xml.Decoder) (string, bool, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", false, fmt.Errorf("parse property list: %w", err)
		}
		switch t := token.(type) {
		case xml.StartElement:
			if t.Name.Local != "key" {
				return "", false, fmt.Errorf("property list dictionary has <%s> where a <key> belongs", t.Name.Local)
			}
			key, err := readText(decoder, "key")
			return key, false, err
		case xml.EndElement:
			if t.Name.Local != "dict" {
				return "", false, fmt.Errorf("property list has an unexpected </%s>", t.Name.Local)
			}
			return "", true, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return "", false, errors.New("property list dictionary has text outside a value")
			}
		default:
			if !ignorable(token) {
				return "", false, errors.New("property list dictionary has unexpected content")
			}
		}
	}
}

func nextElement(decoder *xml.Decoder) (xml.StartElement, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return xml.StartElement{}, fmt.Errorf("parse property list: %w", err)
		}
		switch t := token.(type) {
		case xml.StartElement:
			return t, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return xml.StartElement{}, errors.New("property list has text outside a value")
			}
		default:
			if !ignorable(token) {
				return xml.StartElement{}, errors.New("property list has an unexpected end of element")
			}
		}
	}
}

func expectEnd(decoder *xml.Decoder, name string) error {
	for {
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("parse property list: %w", err)
		}
		switch t := token.(type) {
		case xml.EndElement:
			if t.Name.Local != name {
				return fmt.Errorf("property list has </%s> where </%s> belongs", t.Name.Local, name)
			}
			return nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return errors.New("property list has text outside a value")
			}
		default:
			if !ignorable(token) {
				return fmt.Errorf("property list has more than one value inside <%s>", name)
			}
		}
	}
}

func readText(decoder *xml.Decoder, name string) (string, error) {
	var text strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", fmt.Errorf("parse property list: %w", err)
		}
		switch t := token.(type) {
		case xml.CharData:
			text.Write(t)
		case xml.Comment:
		case xml.EndElement:
			if t.Name.Local != name {
				return "", fmt.Errorf("property list <%s> ends with </%s>", name, t.Name.Local)
			}
			return text.String(), nil
		default:
			return "", fmt.Errorf("property list <%s> holds markup", name)
		}
	}
}

func readStringArray(decoder *xml.Decoder) ([]string, error) {
	values := []string{}
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("parse property list: %w", err)
		}
		switch t := token.(type) {
		case xml.StartElement:
			if t.Name.Local != "string" {
				return nil, fmt.Errorf("ProgramArguments holds <%s>, want <string>", t.Name.Local)
			}
			value, err := readText(decoder, "string")
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		case xml.EndElement:
			if t.Name.Local != "array" {
				return nil, fmt.Errorf("ProgramArguments ends with </%s>", t.Name.Local)
			}
			return values, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return nil, errors.New("ProgramArguments has text outside a value")
			}
		default:
			if !ignorable(token) {
				return nil, errors.New("ProgramArguments has unexpected content")
			}
		}
	}
}

func skipValue(decoder *xml.Decoder, start xml.StartElement, depth int) error {
	if depth > maxDepth {
		return errors.New("property list nests too deeply")
	}
	switch start.Name.Local {
	case "string", "integer", "real", "date", "data":
		_, err := readText(decoder, start.Name.Local)
		return err
	case "true", "false":
		return expectEnd(decoder, start.Name.Local)
	case "array":
		for {
			element, end, err := nextValueOrEnd(decoder, "array")
			if err != nil || end {
				return err
			}
			if err := skipValue(decoder, element, depth+1); err != nil {
				return err
			}
		}
	case "dict":
		seen := map[string]bool{}
		for {
			key, done, err := nextKey(decoder)
			if err != nil || done {
				return err
			}
			if seen[key] {
				return fmt.Errorf("property list repeats the key %q", key)
			}
			seen[key] = true
			value, err := nextElement(decoder)
			if err != nil {
				return err
			}
			if err := skipValue(decoder, value, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("property list has an unknown value type <%s>", start.Name.Local)
	}
}

func nextValueOrEnd(decoder *xml.Decoder, container string) (xml.StartElement, bool, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return xml.StartElement{}, false, fmt.Errorf("parse property list: %w", err)
		}
		switch t := token.(type) {
		case xml.StartElement:
			return t, false, nil
		case xml.EndElement:
			if t.Name.Local != container {
				return xml.StartElement{}, false, fmt.Errorf("property list <%s> ends with </%s>", container, t.Name.Local)
			}
			return xml.StartElement{}, true, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return xml.StartElement{}, false, errors.New("property list has text outside a value")
			}
		default:
			if !ignorable(token) {
				return xml.StartElement{}, false, errors.New("property list has unexpected content")
			}
		}
	}
}

func ignorable(token xml.Token) bool {
	switch token.(type) {
	case xml.Comment, xml.ProcInst, xml.Directive:
		return true
	}
	return false
}
