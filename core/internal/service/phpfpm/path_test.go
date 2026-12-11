package phpfpm

import "testing"

func TestCleanRequestPath(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"", "/index.php"},
		{"/", "/index.php"},
		{"index.php", "/index.php"},
		// %2f 解码后形成的尾斜杠：必须还原成 .php，不能落进静态分支
		{"config/config.docker.inc.php/", "/config/config.docker.inc.php"},
		{"config//config.inc.php//", "/config/config.inc.php"},
		{"config/./config.inc.php/.", "/config/config.inc.php"},
		{"skins/../config/config.inc.php", "/config/config.inc.php"},
		{"../../etc/passwd", "/etc/passwd"},
		{"skins/elastic/styles/styles.min.css", "/skins/elastic/styles/styles.min.css"},
	}

	for _, tt := range tests {
		if got := cleanRequestPath(tt.raw); got != tt.want {
			t.Errorf("cleanRequestPath(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
}

func TestIsForbiddenPath(t *testing.T) {
	forbidden := []string{
		"/config/config.inc.php",
		"/config/config.docker.inc.php",
		"/CONFIG/config.inc.php",
		"/temp/foo.css",
		"/logs/errors.log",
		"/bin/update.sh",
		"/SQL/postgres.initial.sql",
		"/installer/index.php",
		"/vendor/autoload.php",
		"/tests/bootstrap.php",
		"/program/include/rcmail.php",
		"/program/lib/Roundcube/rcube.php",
		"/program/localization/en_US/labels.inc",
		"/program/steps/mail/func.inc",
		"/program/actions/mail/index.php",
		"/.git/config",
		"/.htaccess",
		"/plugins/foo/.env",
	}
	for _, p := range forbidden {
		if !isForbiddenPath(p) {
			t.Errorf("isForbiddenPath(%q) = false, want true", p)
		}
	}

	allowed := []string{
		"/index.php",
		"/skins/elastic/styles/styles.min.css",
		"/program/js/app.min.js",
		"/program/resources/blank.gif",
		"/plugins/markasjunk/markasjunk.min.js",
	}
	for _, p := range allowed {
		if isForbiddenPath(p) {
			t.Errorf("isForbiddenPath(%q) = true, want false", p)
		}
	}
}

func TestIsServableStatic(t *testing.T) {
	servable := []string{
		"/skins/elastic/styles/styles.min.css",
		"/program/js/app.min.js",
		"/skins/elastic/images/logo.svg",
		"/skins/elastic/fonts/roboto.woff2",
		"/program/resources/sound.mp3",
		"/skins/elastic/images/favicon.ICO",
	}
	for _, p := range servable {
		if !isServableStatic(p) {
			t.Errorf("isServableStatic(%q) = false, want true", p)
		}
	}

	notServable := []string{
		"/index.php",
		"/config/config.inc.php",
		"/foo.PHP",
		"/foo.phtml",
		"/foo.inc",
		"/composer.json",
		"/README.md",
		"/LICENSE",
		"/CHANGELOG",
		"/skins/elastic",
		"/foo.php.bak",
		"/foo.sql",
	}
	for _, p := range notServable {
		if isServableStatic(p) {
			t.Errorf("isServableStatic(%q) = true, want false", p)
		}
	}
}
