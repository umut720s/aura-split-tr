package manifest

import (
	"bytes"
	"os"
	"testing"
)

func TestExportParity(t *testing.T) {
	b, err := os.ReadFile("../../tools/leaktest/executable_manifest.json")
	if err != nil || !bytes.Equal(b, JSON()) {
		t.Fatalf("regenerate executable manifest with go run ./internal/manifest/cmd/export: %v", err)
	}
}

func TestMembership(t *testing.T) {
	for _, root := range append(Roots(), "DiscordCustom", "DiscordOther", "discord-backup") {
		p := `C:\Users\fixture\AppData\Local\` + root + `\app-1\audio_effects_helper.exe`
		want := root != "DiscordCustom" && root != "DiscordOther" && root != "discord-backup"
		if Accepts(p) != want {
			t.Fatal(p)
		}
	}
	for _, tail := range []string{`app-1\utility.exe`, `app-1\modules\other\other\extra.exe`, `app-1\..\app-1\Discord.exe`, `unrelated.exe`} {
		if Accepts(`C:\Users\fixture\AppData\Local\Discord\` + tail) {
			t.Fatal(tail)
		}
	}
	if Exact(`C:\Users\fixture\AppData\Local\Discord\app-1\Discord.exe`, []string{`C:\Users\fixture\AppData\Local\Discord\Update.exe`}) {
		t.Fatal("prefix accepted")
	}
}

// The layout that Discord 1.0.9275 leaves on disk: the next client waits in
// its own phoenix-* directory, and the launcher and updater in the root.
func TestDiscordDirectories(t *testing.T) {
	const inst = `C:\Users\fixture\AppData\Local\Discord\`
	for tail, class := range map[string]string{
		`Discord.exe`:                                                           "desktop",
		`updater_bootstrap.exe`:                                                 "helpers",
		`app-1.0.9275\updater_bootstrap.exe`:                                    "helpers",
		`phoenix-2.0.102170\Discord.exe`:                                        "desktop",
		`phoenix-2.0.102170\Discord Helper (Crash Handler).exe`:                 "helpers",
		`phoenix-2.0.102170\Discord Helper (GPU).exe`:                           "helpers",
		`phoenix-2.0.102170\DiscordHookHelper.exe`:                              "helpers",
		`phoenix-2.0.102170\DiscordHookHelper64.exe`:                            "helpers",
		`phoenix-2.0.102170\DiscordSystemHelper.exe`:                            "helpers",
		`phoenix-2.0.102170\discord_media.exe`:                                  "helpers",
		`phoenix-2.0.102170\video-codec-probe.exe`:                              "helpers",
		`phoenix-2.0.1\modules\discord_clips-0\discord_clips\discord_clips.exe`: "helpers",
		`later-3.0.1\Discord.exe`:                                               "desktop",
	} {
		if p := inst + tail; !Accepts(p) || Class(p) != class {
			t.Errorf("%s: accepted %v, class %q", tail, Accepts(p), Class(p))
		}
	}
	for _, tail := range []string{
		`packages\Discord.exe`, `install-state\Discord.exe`, `phoenix\Discord.exe`,
		`phoenix-2.0.1\utility.exe`, `phoenix-2.0.1\sub\Discord.exe`, `phoenix-2.0.1\Discord Helper.exe`,
		`DiscordPTB-copy.exe`, `gpu_encoder_helper.exe`,
	} {
		if Accepts(inst + tail) {
			t.Errorf("accepted %s", tail)
		}
	}
}

func TestBrowserExactRoot(t *testing.T) {
	for _, p := range []string{`C:\Program Files\AuraSplitTR-Browser\firefox.exe`, `D:\PROGRAM FILES\AuraSplitTR-Browser\crashreporter.exe`, `C:\Program Files\AuraSplitTR-Browser\updater.exe`} {
		if Class(p) != BrowserClass || !Exact(p, []string{p}) {
			t.Fatal(p)
		}
	}
	for _, p := range []string{`C:\Program Files\Mozilla Firefox\firefox.exe`, `C:\Users\fixture\Program Files\AuraSplitTR-Browser\firefox.exe`, `C:\Program Files\AuraSplitTR-Browser\sub\firefox.exe`, `C:\Program Files\AuraSplitTR-Browser\..\firefox.exe`, `C:\Program Files\AuraSplitTR-Browser\firefox.exe:other.exe`, `C:\Program Files\AuraSplitTR-Browser-old\firefox.exe`} {
		if Accepts(p) {
			t.Fatal(p)
		}
	}
}
