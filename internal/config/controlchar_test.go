package config

import (
	"slices"
	"strings"
	"testing"
)

// namesTakenAsGiven are the settings that take any name or identifier: each must load with an ordinary
// one, non-ASCII letters included, so the walk below sees the control character refused, not the
// context (#1259).
var namesTakenAsGiven = []string{
	"resource-name", "oidc-client-id", "oidc-client-key-id", "oidc-audience", "oidc-subject-claim", "oidc-roles-claim", "oidc-groups-claim",
	"oidc-name", "obo-audience", "obo-client-id", "obo-client-key-id", "operator-name", "scope-description",
}

// wordingSettings are those of namesTakenAsGiven read by parseWording, which refuses every formatting
// character; the others take a zero-width joiner, which some languages' words hold.
var wordingSettings = []string{"oidc-name", "operator-name", "scope-description"}

// Every setting shown as given, and every list, refuses a control or formatting character, naming the
// setting and not showing the value; one that takes any name says why. Paths,
// secrets, commands and environment lines have other shapes. A new setting is covered with no code to
// add, and one that takes any name must be in namesTakenAsGiven.
func TestEverySettingShownAsGivenRefusesAControlCharacter(t *testing.T) {
	var named []string
	for _, s := range registry {
		if s.shape != asGivenShape && s.shape != listShape {
			continue
		}
		c := readContextOf(s)
		load := func(value string) error {
			_, _, err := Load(c.args, append(without(s.Env())(slices.Clone(c.env)), s.Env()+"="+value), c.files)
			return err
		}
		takesAName := s.shape == asGivenShape && load("namé") == nil
		if takesAName {
			named = append(named, s.Name)
			for _, word := range []string{"می\u200cخواهم", "क्\u200dष"} {
				if err := load(word); (err != nil) != slices.Contains(wordingSettings, s.Name) {
					t.Errorf("%s=%q: %v; want a word with a joiner refused only by page wording", s.Env(), word, err)
				}
			}
		}
		for _, value := range []string{"na\amé", "na\x7fmé", "na\u009fmé", "na\u202emé", "na\u200bmé"} {
			err := load(value)
			switch {
			case err == nil || !isConfigError(err) || !strings.Contains(err.Error(), s.Env()):
				t.Errorf("%s=%q: %v; want it refused, naming the setting", s.Env(), value, err)
			case strings.Contains(err.Error(), value):
				t.Errorf("%s=%q: the refusal shows the value: %v", s.Env(), value, err)
			case takesAName && !strings.Contains(err.Error(), "it has a control or formatting character"):
				t.Errorf("%s=%q: %v; want the reason to be the character", s.Env(), value, err)
			case !strings.Contains(err.Error(), "not shown"):
				t.Errorf("%s=%q: %v; want the value itself refused, not the settings beside it: give the setting a context it is read in (readContextOf)", s.Env(), value, err)
			}
		}
	}
	slices.Sort(named)
	want := slices.Sorted(slices.Values(namesTakenAsGiven))
	if !slices.Equal(named, want) {
		t.Errorf("settings that take any name: %q, want %q: list a new one in namesTakenAsGiven, and give one missing here a context it is read in (readContextOf)", named, want)
	}
}

// A resources file's own resource-name follows the same rule, named by its key.
func TestAResourcesFilesNameRefusesAControlCharacter(t *testing.T) {
	const file = `{"resources":[{"name":"a","path":"/a","upstream-url":"http://a:9000/mcp","resource-name":"Caf%sé"}]}`
	if _, err := loadResources(t, strings.Replace(file, "%s", "", 1), nil); err != nil {
		t.Fatalf("an ordinary name: %v, want it to load", err)
	}
	_, err := loadResources(t, strings.Replace(file, "%s", `\u0007`, 1), nil)
	if err == nil || !isConfigError(err) || !strings.Contains(err.Error(), "resource a: resource-name: ") || strings.Contains(err.Error(), "Caf") {
		t.Errorf("a control character: %v, want it refused, naming the resource and the key and not showing the name", err)
	}
}
