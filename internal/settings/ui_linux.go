package settings

import "errors"

type Theme string

const (
	ThemeLight  Theme = "light"
	ThemeMedium Theme = "medium"
	ThemeDark   Theme = "dark"
	ThemeNord   Theme = "nord"
	ThemeSand   Theme = "sand"
)

type Language string

const (
	LanguageRU Language = "ru"
	LanguageEN Language = "en"
)

var ErrInvalidUIPreferences = errors.New("invalid UI preferences")

type UIPreferences struct {
	Theme    Theme    `json:"theme,omitempty"`
	Language Language `json:"language,omitempty"`
}

type UIPatch struct {
	Theme    *Theme
	Language *Language
}

func (t Theme) valid() bool {
	return t == ThemeLight || t == ThemeMedium || t == ThemeDark || t == ThemeNord || t == ThemeSand
}

func (l Language) valid() bool {
	return l == LanguageRU || l == LanguageEN
}

func (p UIPreferences) valid() bool {
	return (p.Theme == "" || p.Theme.valid()) && (p.Language == "" || p.Language.valid())
}

func (p UIPreferences) withDefaults() UIPreferences {
	if p.Theme == "" {
		p.Theme = ThemeMedium
	}
	return p
}

func (r *Registry) UI() UIPreferences {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.state.UI.withDefaults()
}

func (r *Registry) PatchUI(patch UIPatch) (UIPreferences, error) {
	if patch == (UIPatch{}) || patch.Theme != nil && !patch.Theme.valid() ||
		patch.Language != nil && !patch.Language.valid() {
		return UIPreferences{}, ErrInvalidUIPreferences
	}

	var updated UIPreferences
	err := r.change(func(next *Settings) error {
		if patch.Theme != nil {
			next.UI.Theme = *patch.Theme
		}
		if patch.Language != nil {
			next.UI.Language = *patch.Language
		}
		updated = next.UI.withDefaults()
		return nil
	})
	if !applied(err) {
		return UIPreferences{}, err
	}
	return updated, err
}
