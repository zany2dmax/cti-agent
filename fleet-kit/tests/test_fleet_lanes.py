#!/usr/bin/env python3
"""FLEET_LANES: the lanes a box runs.

A lane left out has its timer turned off by the installer (install-fedora.sh),
is listed as off on purpose by fleet-timers so the check-in does not report it
or run its credential checks, needs none of its settings (fleet-config) and
must be "off" in the check-in's verdict (cti-checkin-verdict; Go test in
internal/checkin). Unset, every lane runs, as before.

    python3 -m unittest discover -s fleet-kit/tests
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
FLEET = REPO / "fleet-kit" / "fleet"
INSTALLER = REPO / "fleet-kit" / "install-fedora.sh"


def lanes_block():
    """The installer's FLEET_LANES block, to run on its own."""
    text = INSTALLER.read_text(encoding="utf-8")
    return text[text.index('LANE_LIST="$SRC/fleet/lanes.list"'):text.index("# org_compose CORE NAME OUT")]


def run_installer_block(lanes, after):
    stubs = f"""
SRC={FLEET.parent}
cfgval() {{ printf '%s' {lanes!r}; }}
bad() {{ echo "BAD $*"; }}
bail() {{ echo "BAIL"; exit 1; }}
ok() {{ echo "OK $*"; }}
info() {{ echo "INFO $*"; }}
warn() {{ echo "WARN $*"; }}
"""
    return subprocess.run(["bash", "-c", stubs + lanes_block() + after], capture_output=True, text=True, check=False)


class TheInstaller(unittest.TestCase):
    def test_unset_is_no_lane(self):
        r = run_installer_block("", "lane_in_use appscan && echo IN || echo OUT")
        self.assertIn("INFO lanes in use: none yet", r.stdout)
        self.assertIn("OUT", r.stdout)

    def test_a_list_turns_the_rest_off(self):
        r = run_installer_block("checkin,digest,scout", """
for l in digest scout appscan mailbox; do lane_in_use $l && echo "$l on" || echo "$l off"; done
""")
        self.assertIn("OK lanes in use (FLEET_LANES): checkin, digest, scout", r.stdout)
        for want in ("digest on", "scout on", "appscan off", "mailbox off"):
            self.assertIn(want, r.stdout)

    def test_a_timer_maps_to_its_lane(self):
        r = run_installer_block("", """
for t in cti-agent-weekly.timer cti-agent-digest.timer cti-agent-vmscan.timer cti-agent-nosuch.timer; do
  echo "$t=$(timer_lane $t)"
done
""")
        for want in ("cti-agent-weekly.timer=digest", "cti-agent-digest.timer=digest",
                     "cti-agent-vmscan.timer=vmscan", "cti-agent-nosuch.timer=\n"):
            self.assertIn(want, r.stdout + "\n")

    def test_a_name_that_is_no_lane_stops_the_install(self):
        r = run_installer_block("digest,nosuch", "echo REACHED")
        self.assertIn('BAD FLEET_LANES names "nosuch", which is not a lane', r.stdout)
        self.assertIn("BAIL", r.stdout)
        self.assertNotIn("REACHED", r.stdout)

    def test_off_timers_are_turned_off_and_not_reported_as_missing(self):
        text = INSTALLER.read_text(encoding="utf-8")
        self.assertIn('if [ -n "$lane" ] && ! lane_in_use "$lane" && [ "$(unit_state "$unit")" = enabled ]; then', text)
        self.assertIn('run systemctl disable --now "$unit"', text)
        self.assertIn('info "$unit off: lane $lane is not in FLEET_LANES"', text)
        self.assertIn('run install -m 0644 -o root -g root "$SRC/fleet/lanes.list" "$CODE_DIR/share/lanes.list"', text)


def settings_functions():
    """The installer's own settings_files and cfgval."""
    text = INSTALLER.read_text(encoding="utf-8")
    return text[text.index("settings_files() {"):text.index("# ─────", text.index("cfgval() {"))]


class TheUpgradeToOptInLanes(unittest.TestCase):
    """Unset FLEET_LANES used to be every lane and is now none. The installer
    writes the old box's lanes out, once, so an upgrade changes nothing."""

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.conf, self.code, self.units = self.dir / "etc", self.dir / "opt", self.dir / "units"
        for d in (self.conf / "fleet.d", self.code / "share", self.units):
            d.mkdir(parents=True)
        self.core = self.conf / "fleet.d" / "00-core.env"
        self.known = [ln.split("\t", 1)[0] for ln in (FLEET / "lanes.list").read_text().splitlines()
                      if ln.strip() and not ln.startswith("#")]

    def old_list(self, lanes):
        (self.code / "share" / "lanes.list").write_text(
            "# the old version's\n" + "".join(f"{n}\t{n}\t-\trun-{n}\tx\n" for n in lanes))

    def run_it(self, mode="install", after="lanes_mark", timers_on=True):
        # systemctl as the box would answer: by default a lane timer is on (a
        # box that ran lanes); timers_on=False is a box where none ever was.
        state = "enabled" if timers_on else "disabled"
        stubs = f"""
systemctl() {{ [ "$1" = is-enabled ] && {{ case "$2" in cti-agent-digest.timer) echo {state}; [ {state} = enabled ];; *) echo disabled; false;; esac; }}; }}
SRC={FLEET.parent}
CONF_DIR={self.conf}
CODE_DIR={self.code}
UNIT_DIR={self.units}
MODE={mode}
bad() {{ echo "BAD $*"; }}
bail() {{ echo "BAIL"; exit 1; }}
ok() {{ echo "OK $*"; }}
info() {{ echo "INFO $*"; }}
warn() {{ echo "WARN $*"; }}
"""
        return subprocess.run(["bash", "-c", stubs + settings_functions() + lanes_block() + after],
                              capture_output=True, text=True, check=False)

    def lanes_lines(self):
        return [ln for ln in self.core.read_text().splitlines() if ln.startswith("FLEET_LANES=")]

    def test_an_old_box_keeps_every_lane_it_ran(self):
        self.core.write_text("FLEET_ORG=x\n#FLEET_LANES=checkin,digest\nFLEET_DEV_EMAIL=\n")
        self.old_list(self.known)
        r = self.run_it()
        self.assertNotIn("BAIL", r.stdout, r.stdout + r.stderr)
        want = "FLEET_LANES=" + ",".join(self.known)
        self.assertEqual(self.lanes_lines(), [want])
        text = self.core.read_text()
        self.assertIn("# Written by the upgrade to opt-in lanes", text)
        self.assertNotIn("#FLEET_LANES=checkin,digest", text, "the commented-out line was the one set")
        self.assertIn("FLEET_DEV_EMAIL=", text)
        self.assertIn("WARN FLEET_LANES was unset, which meant every lane; it now means none.", r.stdout)
        self.assertTrue((self.conf / "lanes-opt-in").is_file())
        # Once: the second run changes nothing.
        before = self.core.read_text()
        r = self.run_it()
        self.assertEqual(self.core.read_text(), before)
        self.assertNotIn("WARN", r.stdout)

    def test_an_old_box_that_never_ran_a_lane_keeps_none(self):
        # A test VM installed before opt-in: every lane's unit and settings
        # file, but no timer ever turned on. Writing every lane out would make
        # every lane's settings required on a box that runs nothing.
        self.core.write_text("FLEET_ORG=x\n#FLEET_LANES=\n")
        self.old_list(self.known)
        r = self.run_it(timers_on=False)
        self.assertNotIn("BAIL", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.lanes_lines(), [], "no FLEET_LANES line is written")
        self.assertIn("this box ran no lane: FLEET_LANES stays empty", r.stdout)
        self.assertIn("INFO lanes in use: none yet", r.stdout)
        self.assertTrue((self.conf / "lanes-opt-in").is_file())
        r = self.run_it(timers_on=False, after="lane_in_use digest && echo ON || echo OFF")
        self.assertIn("OFF", r.stdout)

    def test_a_lane_this_release_adds_stays_off(self):
        self.core.write_text("")
        self.old_list(["checkin", "digest"])
        r = self.run_it(after="lane_in_use scout && echo SCOUT-ON || echo SCOUT-OFF")
        self.assertEqual(self.lanes_lines(), ["FLEET_LANES=checkin,digest"])
        self.assertIn("SCOUT-OFF", r.stdout)

    def test_an_explicit_list_is_kept_and_an_empty_line_on_an_old_box_is_every_lane(self):
        self.core.write_text("FLEET_LANES=digest,scout\n")
        self.old_list(self.known)
        self.run_it()
        self.assertEqual(self.lanes_lines(), ["FLEET_LANES=digest,scout"])
        (self.conf / "lanes-opt-in").unlink()
        self.core.write_text("FLEET_LANES=\n")
        self.run_it()
        self.assertEqual(self.lanes_lines(), ["FLEET_LANES=" + ",".join(self.known)])

    def test_after_the_upgrade_empty_is_none(self):
        self.core.write_text("FLEET_LANES=\n")
        self.old_list(self.known)
        (self.conf / "lanes-opt-in").write_text("# marker\n")
        r = self.run_it(after="lane_in_use digest && echo ON || echo OFF")
        self.assertEqual(self.lanes_lines(), ["FLEET_LANES="])
        self.assertIn("INFO lanes in use: none yet", r.stdout)
        self.assertIn("OFF", r.stdout)

    def test_a_new_box_writes_nothing_but_the_marker(self):
        r = self.run_it()
        self.assertIn("INFO lanes in use: none yet", r.stdout)
        self.assertFalse(self.core.exists())
        self.assertTrue((self.conf / "lanes-opt-in").is_file())

    def test_a_dry_run_changes_nothing(self):
        self.core.write_text("#FLEET_LANES=\n")
        self.old_list(self.known)
        r = self.run_it(mode="dryrun")
        self.assertIn("INFO   would set FLEET_LANES=" + ",".join(self.known), r.stdout)
        self.assertEqual(self.core.read_text(), "#FLEET_LANES=\n")
        self.assertFalse((self.conf / "lanes-opt-in").exists())

    def test_without_an_old_lane_list_the_installed_units_say(self):
        self.core.write_text("")
        (self.units / "cti-agent-weekly.service").write_text("")
        (self.units / "cti-agent-vmscan.service").write_text("")
        self.run_it()
        self.assertEqual(self.lanes_lines(), ["FLEET_LANES=digest,vmscan"])

    def test_a_lane_this_release_removed_is_dropped_not_fatal(self):
        self.core.write_text("FLEET_LANES=digest,gone\n")
        self.old_list(["digest", "gone"])
        (self.conf / "lanes-opt-in").write_text("# marker\n")
        r = self.run_it()
        self.assertNotIn("BAIL", r.stdout)
        self.assertIn("WARN lane gone is not in this release; dropped from FLEET_LANES", r.stdout)
        self.assertEqual(self.lanes_lines(), ["FLEET_LANES=digest"])
        # The upgrade's own list drops it too.
        self.core.write_text("")
        (self.conf / "lanes-opt-in").unlink()
        self.run_it()
        self.assertEqual(self.lanes_lines(), ["FLEET_LANES=digest"])

    def test_a_typo_still_stops_the_install(self):
        self.core.write_text("FLEET_LANES=digest,nosuch\n")
        self.old_list(self.known)
        r = self.run_it()
        self.assertIn('BAD FLEET_LANES names "nosuch", which is not a lane', r.stdout)
        self.assertIn("BAIL", r.stdout)
        self.assertEqual(self.lanes_lines(), ["FLEET_LANES=digest,nosuch"])

    def test_a_line_in_a_lane_file_is_the_one_rewritten(self):
        self.core.write_text("#FLEET_LANES=x\n")
        lane_file = self.conf / "fleet.d" / "digest.env"
        lane_file.write_text("FLEET_LANES=digest,gone\n")
        self.old_list(["digest", "gone"])
        (self.conf / "lanes-opt-in").write_text("# marker\n")
        self.run_it()
        self.assertIn("FLEET_LANES=digest\n", lane_file.read_text())
        self.assertEqual(self.core.read_text(), "#FLEET_LANES=x\n")


class FleetTimers(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / "share").mkdir()
        shutil.copy(FLEET / "lanes.list", self.dir / "share" / "lanes.list")
        fake = self.dir / "systemctl"
        fake.write_text("#!/bin/bash\necho TIMERS\n")
        fake.chmod(0o755)
        text = (FLEET / "bin" / "fleet-timers").read_text(encoding="utf-8")
        self.script = self.dir / "fleet-timers"
        self.script.write_text(text.replace("SYSTEMCTL=/usr/bin/systemctl", f"SYSTEMCTL={fake}"))

    def run_it(self, lanes):
        env = dict(os.environ, FLEET_CODE=str(self.dir))
        env.pop("FLEET_LANES", None)
        if lanes is not None:
            env["FLEET_LANES"] = lanes
        return subprocess.run(["bash", str(self.script), "--all"], capture_output=True, text=True, env=env, check=False)

    def test_unset_is_every_lane_off(self):
        r = self.run_it(None)
        self.assertEqual(r.returncode, 0)
        self.assertIn("Off on purpose (not in FLEET_LANES): checkin digest scout", r.stdout)

    def test_every_lane_named_says_nothing_more(self):
        r = self.run_it(",".join(ln.split("\t", 1)[0] for ln in (FLEET / "lanes.list").read_text().splitlines()
                                 if ln.strip() and not ln.startswith("#")))
        self.assertEqual((r.returncode, r.stdout), (0, "TIMERS\n"))

    def test_the_off_lanes_are_named(self):
        r = self.run_it("checkin,digest,scout,vmscan")
        self.assertEqual(r.returncode, 0)
        self.assertIn("Off on purpose (not in FLEET_LANES): patchtuesday appscan appowners domains supplier mailbox proton mailbrief mailclean defender assess.", r.stdout)
        self.assertNotIn("--check", r.stdout, "the beat runs no credential check any more")

    def test_a_value_with_odd_characters_is_not_read(self):
        r = self.run_it("digest;rm -rf /")
        self.assertIn("FLEET_LANES has characters a lane name does not; not read", r.stdout)
        self.assertNotIn("Off on purpose", r.stdout)


class TheBeatsReadOnlyWrappersGetNoSecrets(unittest.TestCase):
    def test_credentials_map(self):
        # fleet-timers once wrote its code path so that the settings generator
        # took it for a call to the cti-agent wrapper and granted it every
        # secret, which a hand run through the wrapper would then receive.
        lines = (FLEET / "credentials.map").read_text(encoding="utf-8").splitlines()
        granted = {ln.split()[0] for ln in lines if ln.strip() and not ln.startswith("#")}
        for w in ("fleet-timers", "fleet-journal", "fleet-board"):
            self.assertNotIn(w, granted, f"{w} is granted secrets in credentials.map")


class FleetConfig(unittest.TestCase):
    def setUp(self):
        loader = importlib.machinery.SourceFileLoader("fleet_config", str(FLEET / "bin" / "fleet-config"))
        spec = importlib.util.spec_from_loader("fleet_config", loader)
        self.fc = importlib.util.module_from_spec(spec)
        loader.exec_module(self.fc)
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def check(self, text, manifest):
        p = self.dir / "00-core.env"
        p.write_text(text)
        return self.fc.check([p], manifest)

    def manifest(self):
        m = self.fc.load_manifest(FLEET / "settings.manifest")
        # A lane setting that is required, as a future lane's could be.
        m["SUBNETS_SHEET"] = dict(m["SUBNETS_SHEET"], required="always")
        return m

    def test_an_unused_lanes_required_setting_is_not_missing(self):
        m = self.manifest()
        self.assertEqual(m["SUBNETS_SHEET"]["file"], "vmscan")
        missing = lambda r: {x["key"] for x in r["missing"]}  # noqa: E731
        # Unset is no lanes: nothing is required.
        self.assertEqual(missing(self.check("", m)), set())
        self.assertIn("SUBNETS_SHEET", missing(self.check("FLEET_LANES=digest,vmscan\n", m)))
        self.assertNotIn("SUBNETS_SHEET", missing(self.check("FLEET_LANES=digest, scout\n", m)))
        # A core setting is required by the lanes that read it (2.0.2): scout
        # reads GRAPH_MAILBOX, the Proton lanes do not.
        self.assertIn("GRAPH_MAILBOX", missing(self.check("FLEET_LANES=scout\n", m)))
        self.assertNotIn("GRAPH_MAILBOX", missing(self.check("FLEET_LANES=proton,mailbrief,mailclean\n", m)))

    def test_a_name_that_is_no_lane_is_a_problem(self):
        r = self.check("FLEET_LANES=digest,nosuch\n", self.manifest())
        self.assertEqual(r["unknown_lanes"], ["nosuch"])
        self.assertEqual(self.check("FLEET_LANES=digest\n", self.manifest())["unknown_lanes"], [])


class FleetConfigFileChecks(unittest.TestCase):
    """Two things fleet-config check missed on a real box (2026-12-07): a
    misspelt lane file (mailbried.env) that no unit loads, and a value with an
    unquoted space that bash ran as a command."""

    def setUp(self):
        loader = importlib.machinery.SourceFileLoader("fleet_config", str(FLEET / "bin" / "fleet-config"))
        spec = importlib.util.spec_from_loader("fleet_config", loader)
        self.fc = importlib.util.module_from_spec(spec)
        loader.exec_module(self.fc)
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / "fleet.d").mkdir()
        self.fc.CONF_DIR = self.dir
        self.fc.LEFTOVER = self.dir / "fleet.env"
        self.fc.UNIT_DIR = self.dir / "no-units-installed"  # use the kit's units

    def write(self, name, text):
        (self.dir / "fleet.d" / name).write_text(text)

    def run_check(self):
        out, err = io.StringIO(), io.StringIO()
        rc = self.fc.main(["check", "--json"], out=out, err=err)
        return rc, json.loads(out.getvalue())

    def test_the_space_rule(self):
        split = ["a b", " a", "a b # note", "'a' b", 'a "b c" d']
        whole = ["a", '"a b"', "'a b'", "a\\ b", "a  # a comment", "", '"a b" # note', "a#b"]
        for v in split:
            with self.subTest(v=v):
                self.assertTrue(self.fc.unquoted_space(v))
        for v in whole:
            with self.subTest(v=v):
                self.assertFalse(self.fc.unquoted_space(v))

    def test_an_unquoted_space_is_a_problem_named_by_key_and_line(self):
        self.write("00-core.env", "FLEET_LANES=mailbrief\n")
        self.write("mailbrief.env", "# interests\nMAILBRIEF_INTERESTS=board games,crowdfunding\n")
        rc, r = self.run_check()
        self.assertEqual(rc, 1)
        self.assertEqual(r["unquoted_spaces"], [{"key": "MAILBRIEF_INTERESTS", "line": "mailbrief.env:2"}])
        out = io.StringIO()
        self.fc.print_check(r, out)
        self.assertIn('quote the whole value, MAILBRIEF_INTERESTS="..."', out.getvalue())
        self.assertNotIn("crowdfunding", out.getvalue(), "a value was printed")

    def test_a_quoted_value_is_not_flagged(self):
        self.write("00-core.env", "FLEET_LANES=mailbrief\n")
        self.write("mailbrief.env", 'MAILBRIEF_INTERESTS="board games,crowdfunding"\n')
        _rc, r = self.run_check()
        self.assertEqual(r["unquoted_spaces"], [])

    def test_a_file_no_unit_loads_is_named_once_with_the_near_miss(self):
        self.write("00-core.env", "FLEET_LANES=mailbrief\n")
        self.write("mailbried.env", "MAILBRIEF_INTERESTS=\"games\"\nMAILBRIEF_TO=\"x@example.com\"\n")
        rc, r = self.run_check()
        self.assertEqual(rc, 1)
        self.assertEqual(r["unloaded_files"], [{"file": "mailbried.env", "did_you_mean": "mailbrief.env"}])
        # Said once, by name - not once per setting as IN THE WRONG FILE.
        self.assertEqual(r["misplaced"], [])
        out = io.StringIO()
        self.fc.print_check(r, out)
        self.assertIn("mailbried.env: no unit loads it (did you mean mailbrief.env?)", out.getvalue())

    def test_every_lane_file_and_core_are_loaded(self):
        loaded = self.fc.loaded_env_files()
        self.assertIn("00-core.env", loaded)
        for lane in self.fc.lane_list():
            with self.subTest(lane=lane):
                self.assertIn(f"{lane}.env", loaded)

    def test_one_named_file_is_not_judged_by_the_units(self):
        p = self.dir / "fleet.d" / "scratch.env"
        p.write_text("FLEET_LANES=digest\n")
        out = io.StringIO()
        self.fc.main(["check", "--json", "--env", str(p)], out=out, err=io.StringIO())
        self.assertEqual(json.loads(out.getvalue())["unloaded_files"], [])


def connectivity_block():
    """The installer's outbound connectivity section, to run on its own."""
    text = INSTALLER.read_text(encoding="utf-8")
    return text[text.index("# reach HOST [PORT] - one TCP connect"):text.index("# ────────────────────────────────────────────────────────── the Go agent")]


class OutboundConnectivity(unittest.TestCase):
    """The installer dials a host only for a lane this box runs. timeout is
    stubbed: it records the host it was asked to dial and fails, so nothing
    leaves the machine."""

    def dialled(self, lanes, settings=""):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        env = tmp / "00-core.env"
        env.write_text(settings)
        stubs = f"""
SRC={FLEET.parent}
CONF_DIR={tmp}
CREDSTORE_DIR={tmp}/none
LANES_IN_USE={lanes!r}
lane_in_use() {{ case ",$LANES_IN_USE," in *",$1,"*) return 0 ;; esac; return 1; }}
settings_files() {{ echo {str(env)!r}; }}
cfgval() {{ sed -n "s/^$1=//p" {str(env)!r} | tail -1; }}
timeout() {{ echo "DIAL $6"; return 1; }}
bold() {{ :; }}; ok() {{ :; }}; warn() {{ echo "WARN $*"; }}; info() {{ echo "INFO $*"; }}
"""
        r = subprocess.run(["bash", "-c", stubs + connectivity_block()], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        return {ln.split()[1] for ln in r.stdout.splitlines() if ln.startswith("DIAL ")}, r.stdout

    def test_no_lanes_dials_nothing(self):
        hosts, out = self.dialled("", "QUALYS_BASE_URL=https://qualysapi.qg2.apps.qualys.com\n")
        self.assertEqual(hosts, set())
        self.assertIn("no outbound host checked", out)
        self.assertNotIn("WARN", out)

    def test_the_proton_lanes_dial_only_claude(self):
        hosts, out = self.dialled("proton,mailbrief,mailclean",
                                  "LOOKUP_PROVIDER=qualys\nGODADDY_PAT=x\nCLAUDE_CODE_OAUTH_TOKEN=x\n")
        self.assertEqual(hosts, {"api.anthropic.com"})
        self.assertNotIn("QUALYS_BASE_URL", out)
        self.assertNotIn("port 25", out)

    def test_the_digest_and_patch_tuesday_lanes_dial_their_hosts(self):
        hosts, out = self.dialled("digest,patchtuesday", "QUALYS_BASE_URL=https://qualysapi.qg2.apps.qualys.com\n")
        for h in ("login.microsoftonline.com", "graph.microsoft.com", "services.nvd.nist.gov", "api.first.org",
                  "www.cisa.gov", "api.msrc.microsoft.com", "www.bleepingcomputer.com", "blog.qualys.com",
                  "qualysapi.qg2.apps.qualys.com"):
            self.assertIn(h, hosts)
        self.assertNotIn("api.godaddy.com", hosts)

    def test_the_domains_lane_dials_its_registrar(self):
        hosts, out = self.dialled("domains", "GODADDY_PAT=x\nLOOKUP_PROVIDER=none\n")
        self.assertIn("api.godaddy.com", hosts)
        self.assertNotIn("api.msrc.microsoft.com", hosts)
        self.assertIn("port 25", out)


if __name__ == "__main__":
    unittest.main()
