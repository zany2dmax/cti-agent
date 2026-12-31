"""update-fedora.sh against throwaway git repositories: it pulls the kit, then
hands over to the installer from the UPDATED kit, and says how to run like every
other command that changes something."""
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def git(cwd, *args):
    return subprocess.run(
        ["git", "-C", str(cwd), "-c", "user.email=t@example.com", "-c", "user.name=t",
         "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
        check=True, capture_output=True, text=True).stdout


def write_installer(kit, marker):
    p = pathlib.Path(kit) / "fleet-kit" / "install-fedora.sh"
    p.write_text(f'#!/usr/bin/env bash\necho "INSTALLER {marker} args=$*"\n', encoding="utf-8")
    p.chmod(0o755)


class UpdateFedora(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.origin = self.tmp / "origin.git"
        subprocess.run(["git", "init", "--bare", "-q", "-b", "main", str(self.origin)], check=True)
        self.kit = self.tmp / "kit"
        (self.kit / "fleet-kit" / "fleet" / "share").mkdir(parents=True)
        shutil.copy(ROOT / "fleet-kit" / "update-fedora.sh", self.kit / "fleet-kit" / "update-fedora.sh")
        shutil.copy(ROOT / "fleet-kit" / "layout.sh", self.kit / "fleet-kit" / "layout.sh")
        shutil.copy(ROOT / "fleet-kit" / "fleet" / "share" / "fleet-mode.sh",
                    self.kit / "fleet-kit" / "fleet" / "share" / "fleet-mode.sh")
        write_installer(self.kit, "one")
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.kit)], check=True)
        git(self.kit, "add", "-A")
        git(self.kit, "commit", "-q", "-m", "one")
        git(self.kit, "tag", "v1.0")
        git(self.kit, "remote", "add", "origin", str(self.origin))
        git(self.kit, "push", "-q", "-u", "origin", "main", "--tags")

    def publish(self, marker, tag=None, edit_updater=False):
        """Another checkout pushes a new release to origin."""
        other = self.tmp / f"other-{marker}"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(other)], check=True)
        write_installer(other, marker)
        if edit_updater:  # the updater itself changes in the update
            p = other / "fleet-kit" / "update-fedora.sh"
            p.write_text(p.read_text(encoding="utf-8") + "\n# changed in the update\n", encoding="utf-8")
        git(other, "add", "-A")
        git(other, "commit", "-q", "-m", marker)
        if tag:
            git(other, "tag", tag)
        git(other, "push", "-q", "origin", "main", "--tags")

    def run_update(self, *args, uid="0"):
        return subprocess.run(
            ["bash", str(self.kit / "fleet-kit" / "update-fedora.sh"), *args],
            check=False, capture_output=True, text=True,
            env={"PATH": os.environ["PATH"], "HOME": str(self.tmp), "FLEET_UPDATE_UID": uid,
                 "CTI_UPDATE_ROOT": str(self.root)})

    @property
    def root(self):
        """The box's filesystem, for the snapshot: code, config, units, state."""
        r = self.tmp / "box"
        if not r.exists():
            for d in ("opt/cti-agent/bin", "etc/cti-agent/fleet.d", "etc/systemd/system", "var/lib/cti-agent/state"):
                (r / d).mkdir(parents=True)
            (r / "opt/cti-agent/bin/cti-scout").write_text("old binary\n")
            (r / "opt/cti-agent/agent").mkdir()
            (r / "opt/cti-agent/agent/cti-agent").write_text("old agent binary\n")
            (r / "etc/cti-agent/fleet.d/00-core.env").write_text("DIGEST_TO=old@example.com\n")
            (r / "etc/systemd/system/cti-agent-scout.service").write_text("[Unit]\nDescription=old\n")
            (r / "etc/systemd/system/other.service").write_text("not the fleet's\n")
            import sqlite3
            db = sqlite3.connect(r / "var/lib/cti-agent/state/memory.db")
            db.execute("CREATE TABLE m (v TEXT)")
            db.execute("INSERT INTO m VALUES ('before')")
            db.commit()
            db.close()
        return r

    def test_it_must_be_told_how_to_run(self):
        r = self.run_update()
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("say how to run it", r.stderr)
        self.assertIn("cti-agent-update", r.stderr)
        r = self.run_update("--dry-run", "--for-real")
        self.assertEqual(r.returncode, 2)
        self.assertIn("contradict", r.stderr)

    def test_a_dry_run_shows_what_is_incoming_and_changes_nothing(self):
        self.publish("two", tag="v1.1")
        r = self.run_update("--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("v1.1", r.stdout)
        self.assertIn("1 new commit", r.stdout)
        self.assertIn("two", r.stdout)
        self.assertNotIn("INSTALLER", r.stdout)
        # Nothing was merged.
        self.assertEqual(git(self.kit, "describe", "--tags", "--always").strip(), "v1.0")

    def test_for_real_pulls_the_kit_then_runs_the_UPDATED_installer(self):
        self.publish("two", tag="v1.1")
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("v1.0 -> v1.1", r.stdout)
        # The point of the script: the installer that ran is the new one,
        # handed --for-real and nothing else.
        self.assertIn("INSTALLER two args=--for-real\n", r.stdout)
        self.assertNotIn("INSTALLER one", r.stdout)

    def test_an_unknown_argument_stops_it_before_the_pull(self):
        # The installer refuses every option it could be handed, so passing one
        # on only ever failed - after the kit had been pulled. Now it stops here.
        self.publish("two", tag="v1.1")
        for args in (("--for-real", "--something"), ("--something", "--for-real"), ("--dry-run", "x")):
            with self.subTest(args=args):
                r = self.run_update(*args)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unknown argument", r.stderr)
                self.assertNotIn("INSTALLER", r.stdout)
                self.assertEqual(git(self.kit, "describe", "--tags", "--always").strip(), "v1.0")


    def test_help_says_how_and_changes_nothing(self):
        self.publish("two", tag="v1.1")
        r = self.run_update("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--dry-run|--for-real", r.stdout)
        self.assertEqual(git(self.kit, "describe", "--tags", "--always").strip(), "v1.0")

    def test_an_up_to_date_kit_still_reinstalls(self):
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("0 new commit", r.stdout)
        self.assertIn("INSTALLER one", r.stdout)

    def test_a_commit_with_no_tag_yet_is_called_out(self):
        self.publish("two")  # pushed with no tag, the 1.5.2 mistake
        r = self.run_update("--for-real")
        self.assertIn("not an exact release tag", r.stdout)

    def test_it_survives_changing_itself_in_the_update(self):
        self.publish("two", tag="v1.1", edit_updater=True)
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("INSTALLER two", r.stdout)

    def test_local_changes_in_the_kit_stop_it(self):
        (self.kit / "fleet-kit" / "install-fedora.sh").write_text("# edited on the box\n", encoding="utf-8")
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 1)
        self.assertIn("local changes", r.stderr)
        self.assertNotIn("INSTALLER", r.stdout)

    def rewrite_upstream(self, retag):
        """What scrub-history.sh then a force push does: the same history with
        new commit ids, and (if retag) the release tag moved onto the new one."""
        other = self.tmp / "rewriter"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(other)], check=True)
        git(other, "commit", "-q", "--amend", "-m", "one, rewritten")
        if retag:
            git(other, "tag", "-f", "v1.0")
            git(other, "push", "-q", "--force", "origin", "main", "--tags")
        else:
            git(other, "push", "-q", "--force", "origin", "main")

    def test_a_rewritten_tag_stops_it_out_loud_with_the_fix(self):
        # Seen for real: git fetch --tags --quiet refuses a moved tag without a
        # word, and set -e ended the update with no output at all.
        self.rewrite_upstream(retag=True)
        for mode in ("--dry-run", "--for-real"):
            r = self.run_update(mode)
            self.assertEqual(r.returncode, 1, mode)
            self.assertIn("nothing was pulled or installed", r.stderr)
            self.assertIn("would clobber existing tag", r.stderr)
            self.assertIn("fetch --force --tags origin", r.stderr)
            self.assertIn("reset --hard", r.stderr)
            self.assertIn("/opt/cti-agent/agent", r.stderr)
            self.assertNotIn("INSTALLER", r.stdout)
        # Printed, never run: the kit still has the old history.
        self.assertEqual(git(self.kit, "log", "-1", "--format=%s").strip(), "one")

    def test_a_moved_tag_with_intact_history_gets_the_tag_fix_not_a_reset(self):
        # What happened to 2.0-rc3: the tag was moved onto a later commit of
        # the same history. Deleting the tag in both checkouts is the fix;
        # the reset steps for a rewritten history would be the wrong advice.
        self.publish("two")
        other = self.tmp / "mover"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(other)], check=True)
        git(other, "tag", "-f", "v1.0")
        git(other, "push", "-q", "--force", "origin", "v1.0")
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Release tag(s) moved upstream after this box fetched them: v1.0", r.stderr)
        self.assertIn(f"sudo git -C {self.kit} tag -d v1.0", r.stderr)
        self.assertIn("sudo git -C /opt/cti-agent/agent tag -d v1.0", r.stderr)
        self.assertNotIn("reset --hard", r.stderr)
        self.assertNotIn("INSTALLER", r.stdout)

    def test_a_rewritten_branch_is_refused_with_the_fix(self):
        self.rewrite_upstream(retag=False)
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 1)
        self.assertIn("cannot be fast-forwarded", r.stderr)
        self.assertIn("reset --hard", r.stderr)
        self.assertNotIn("INSTALLER", r.stdout)

    def test_an_update_takes_a_snapshot_first(self):
        self.publish("two", tag="v1.1")
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 0, r.stderr)
        snaps = sorted((self.root / "var/lib/cti-agent-update").iterdir())
        self.assertEqual(len(snaps), 1)
        d = snaps[0]
        self.assertIn(f"snapshot : {d}", r.stdout)
        for f in ("kit-rev", "code.tgz", "conf.tgz", "units.tgz", "memory.db"):
            self.assertTrue((d / f).exists(), f)
        # The commit BEFORE the pull: a rollback returns to the install that worked.
        self.assertEqual((d / "kit-rev").read_text().strip(), git(self.kit, "rev-parse", "v1.0").strip())
        self.assertEqual(oct(d.stat().st_mode & 0o777), "0o700")

    def test_the_database_is_restored_through_a_fresh_temporary_file(self):
        """Root copies the snapshot into the service account's own folder, so
        a fixed temporary name there could be a planted symlink (Prime threat
        14145937): the copy goes to a name mktemp creates."""
        src = (pathlib.Path(__file__).resolve().parents[1] / "update-fedora.sh").read_text()
        self.assertIn('mktemp "$STATE_DB.restore.XXXXXX"', src)
        self.assertNotIn('"$STATE_DB.restore"', src, "a fixed temporary name is back")

    def test_a_failed_install_is_rolled_back_whole(self):
        p = self.tmp / "other-bad"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(p)], check=True)
        inst = p / "fleet-kit" / "install-fedora.sh"
        # A new install that changes everything, then fails partway.
        inst.write_text(f'''#!/usr/bin/env bash
echo "INSTALLER bad"
echo "new binary" > {self.root}/opt/cti-agent/bin/cti-scout
echo "new" > {self.root}/opt/cti-agent/bin/cti-added-by-new
echo "DIGEST_TO=new@example.com" > {self.root}/etc/cti-agent/fleet.d/00-core.env
echo "[Unit]" > {self.root}/etc/systemd/system/cti-agent-new.service
echo "new agent binary" > {self.root}/opt/cti-agent/agent/cti-agent
mkdir -p {self.root}/etc/cti-agent/quarantine/run1 && echo "moved aside" > {self.root}/etc/cti-agent/quarantine/run1/x
echo "stale" > {self.root}/var/lib/cti-agent/state/memory.db-wal
python3 -c "import sqlite3; d=sqlite3.connect('{self.root}/var/lib/cti-agent/state/memory.db'); d.execute(\\"UPDATE m SET v='migrated'\\"); d.commit()"
exit 7
''')
        inst.chmod(0o755)
        git(p, "add", "-A")
        git(p, "commit", "-q", "-m", "bad")
        git(p, "push", "-q", "origin", "main")
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertIn("the install failed (exit 7). Rolling back", r.stderr)
        self.assertIn("rolled back. The box runs v1.0 again", r.stderr)
        b = self.root
        self.assertEqual((b / "opt/cti-agent/bin/cti-scout").read_text(), "old binary\n")
        self.assertFalse((b / "opt/cti-agent/bin/cti-added-by-new").exists())
        self.assertEqual((b / "etc/cti-agent/fleet.d/00-core.env").read_text(), "DIGEST_TO=old@example.com\n")
        self.assertFalse((b / "etc/systemd/system/cti-agent-new.service").exists())
        self.assertTrue((b / "etc/systemd/system/cti-agent-scout.service").exists())
        self.assertEqual((b / "etc/systemd/system/other.service").read_text(), "not the fleet's\n")
        import sqlite3
        # Pre-release review, 2026-11-30: the digest's binary is in the
        # snapshot, the quarantine the failed install made is kept, and the
        # database goes back 0600 with its stale write-ahead file gone.
        self.assertEqual((b / "opt/cti-agent/agent/cti-agent").read_text(), "old agent binary\n")
        self.assertEqual((b / "etc/cti-agent/quarantine/run1/x").read_text(), "moved aside\n")
        self.assertFalse((b / "var/lib/cti-agent/state/memory.db-wal").exists())
        self.assertEqual(oct((b / "var/lib/cti-agent/state/memory.db").stat().st_mode & 0o777), "0o600")
        db = sqlite3.connect(b / "var/lib/cti-agent/state/memory.db")
        self.assertEqual(db.execute("SELECT v FROM m").fetchone()[0], "before")
        db.close()
        self.assertEqual(git(self.kit, "log", "-1", "--format=%s").strip(), "one")

    def test_rollback_by_hand_restores_the_code_and_leaves_the_database(self):
        self.publish("two", tag="v1.1")
        self.assertEqual(self.run_update("--for-real").returncode, 0)
        b = self.root
        (b / "opt/cti-agent/bin/cti-scout").write_text("new binary\n")
        import sqlite3
        db = sqlite3.connect(b / "var/lib/cti-agent/state/memory.db")
        db.execute("UPDATE m SET v='written since'")
        db.commit()
        db.close()
        r = self.run_update("--rollback", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("v1.1 -> v1.0", r.stdout)
        self.assertIn("Dry run: nothing was restored", r.stdout)
        self.assertEqual((b / "opt/cti-agent/bin/cti-scout").read_text(), "new binary\n")
        r = self.run_update("--rollback", "--for-real")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((b / "opt/cti-agent/bin/cti-scout").read_text(), "old binary\n")
        self.assertEqual(git(self.kit, "describe", "--tags").strip(), "v1.0")
        db = sqlite3.connect(b / "var/lib/cti-agent/state/memory.db")
        self.assertEqual(db.execute("SELECT v FROM m").fetchone()[0], "written since", "a hand rollback kept the lanes' writes")
        db.close()

    def test_a_relocated_layout_is_what_is_snapshotted(self):
        (self.kit / "layout.env").write_text("LAYOUT_CODE_DIR=/srv/fleet/code\nLAYOUT_CONF_DIR=/srv/fleet/etc\n"
                                             "LAYOUT_STATE_DIR=/srv/fleet/state\nLAYOUT_LOG_DIR=/srv/fleet/log\n")
        git(self.kit, "add", "layout.env")
        git(self.kit, "commit", "-q", "-m", "the fork's layout")
        git(self.kit, "push", "-q", "origin", "main")
        b = self.root
        for d in ("srv/fleet/code/bin", "srv/fleet/etc/fleet.d"):
            (b / d).mkdir(parents=True)
        (b / "srv/fleet/code/bin/cti-scout").write_text("relocated binary\n")
        (b / "srv/fleet/etc/fleet.d/00-core.env").write_text("X=1\n")
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 0, r.stderr)
        snap = sorted((b / "var/lib/cti-agent-update").iterdir())[-1]
        import tarfile
        with tarfile.open(snap / "code.tgz") as t:
            self.assertIn("./bin/cti-scout", t.getnames())
        with tarfile.open(snap / "conf.tgz") as t:
            self.assertIn("./fleet.d/00-core.env", t.getnames())
        self.assertFalse((snap / "memory.db").exists(), "the FHS state was snapshotted, not the layout's")

    def test_a_bad_layout_stops_it_before_the_fetch(self):
        (self.kit / "layout.env").write_text("LAYOUT_CODE_DIR=relative\n")
        r = self.run_update("--dry-run")
        self.assertEqual(r.returncode, 1)
        self.assertIn("an absolute path", r.stderr)
        self.assertIn("nothing was fetched or installed", r.stderr)

    def test_rollback_needs_a_mode_and_a_snapshot(self):
        self.assertEqual(self.run_update("--rollback").returncode, 2)
        r = self.run_update("--rollback", "--for-real")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no snapshot to roll back to", r.stderr)

    def test_only_the_last_three_snapshots_are_kept(self):
        snaps = self.root / "var/lib/cti-agent-update"
        snaps.mkdir(parents=True)
        for t in ("20260101T000000Z", "20260102T000000Z", "20260103T000000Z", "20260104T000000Z"):
            (snaps / t).mkdir()
        self.assertEqual(self.run_update("--for-real").returncode, 0)
        kept = sorted(p.name for p in snaps.iterdir())
        self.assertEqual(len(kept), 3)
        self.assertNotIn("20260101T000000Z", kept)
        self.assertNotIn("20260102T000000Z", kept)

    def test_a_fetch_that_fails_says_so(self):
        git(self.kit, "remote", "set-url", "origin", str(self.tmp / "gone.git"))
        r = self.run_update("--dry-run")
        self.assertEqual(r.returncode, 1)
        self.assertIn("could not fetch", r.stderr)
        self.assertIn("git: ", r.stderr)
        self.assertNotIn("would clobber", r.stderr)

    def test_a_real_update_needs_root_but_looking_does_not(self):
        self.assertEqual(self.run_update("--for-real", uid="1000").returncode, 1)
        self.assertEqual(self.run_update("--dry-run", uid="1000").returncode, 0)

    def test_it_will_not_run_from_inside_the_tree_the_installer_pulls(self):
        # The guard is a path check; exercise it on the path alone.
        src = (ROOT / "fleet-kit" / "update-fedora.sh").read_text(encoding="utf-8")
        self.assertIn('"$CODE_DIR"|"$CODE_DIR"/*)', src)  # the layout's code directory

    def test_the_installer_leaves_the_update_command_on_the_box(self):
        inst = (ROOT / "fleet-kit" / "install-fedora.sh").read_text(encoding="utf-8")
        self.assertIn("/usr/local/sbin/cti-agent-update", inst)
        self.assertIn("""exec "\\$real"/$(printf '%q' "$(basename -- "$SRC")")/update-fedora.sh""", inst)
        # And uninstall takes it away again.
        self.assertIn("rm -f /usr/local/sbin/cti-agent-update", inst)

    def wrapper_for(self, src):
        """The cti-agent-update wrapper the installer writes for a kit at src:
        its own heredoc, expanded by bash with SRC set, as the install does."""
        inst = (ROOT / "fleet-kit" / "install-fedora.sh").read_text(encoding="utf-8")
        m = re.search(r"replace_file /usr/local/sbin/cti-agent-update 0755 <<UPDATER\n(.*?)\nUPDATER\n", inst, re.S)
        self.assertIsNotNone(m, "the wrapper's heredoc moved")
        out = self.tmp / "cti-agent-update"
        subprocess.run(["bash", "-c", 'cat > "$OUT" <<UPDATER\n' + m.group(1) + "\nUPDATER\n"],
                       check=True, env={"PATH": os.environ["PATH"], "SRC": str(src), "OUT": str(out)})
        return out

    def test_the_wrapper_runs_a_kit_path_as_data_not_shell(self):
        """A kit path with $(...), backticks or quotes in it is written into
        the root-owned wrapper quoted, so running the wrapper runs the updater
        and nothing else (Prime threat 14508221)."""
        for name in ('kit$(touch PWNED)', 'kit`touch PWNED`', 'k"it', "k'it", "k it"):
            with self.subTest(name=name):
                src = self.tmp / name / "fleet-kit"
                src.mkdir(parents=True)
                (src / "update-fedora.sh").write_text('#!/usr/bin/env bash\necho "UPDATER args=$*"\n', encoding="utf-8")
                (src / "update-fedora.sh").chmod(0o755)
                w = self.wrapper_for(src)
                r = subprocess.run(["bash", str(w), "--dry-run"], cwd=self.tmp, check=False,
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout, "UPDATER args=--dry-run\n")
                self.assertFalse((self.tmp / "PWNED").exists(), "the path ran as a command")

    def test_the_wrapper_refuses_a_kit_others_can_change(self):
        """The wrapper runs the kit as root, so it refuses one that anyone but
        the installing user (root on a box) could have changed: a writable
        file or folder in the kit, or a writable folder above it (Prime threat
        15934896). A clean kit still runs."""
        base = self.tmp / "own"
        src = base / "kit" / "fleet-kit"
        src.mkdir(parents=True)
        os.chmod(base, 0o755)
        os.chmod(base / "kit", 0o755)
        os.chmod(src, 0o755)
        upd = src / "update-fedora.sh"
        upd.write_text('#!/usr/bin/env bash\necho "UPDATER args=$*"\n', encoding="utf-8")
        upd.chmod(0o755)
        w = self.wrapper_for(src)

        def run():
            return subprocess.run(["bash", str(w), "--dry-run"], cwd=self.tmp, check=False,
                                  capture_output=True, text=True)

        r = run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "UPDATER args=--dry-run\n")
        for target, mode, restore in ((upd, 0o775, 0o755), (src, 0o757, 0o755), (base, 0o777, 0o755)):
            with self.subTest(target=target.name, mode=oct(mode)):
                os.chmod(target, mode)
                try:
                    r = run()
                finally:
                    os.chmod(target, restore)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("REFUSING to run the kit as root", r.stderr)
                self.assertNotIn("UPDATER args", r.stdout)

    def test_the_wrapper_runs_the_path_it_checked(self):
        """The wrapper runs the updater by the resolved path it has just
        checked, not by the path written at install time. A kit installed
        through a link was checked at the link's target and then run through
        the link, so whoever could repoint the link between the two chose what
        root ran."""
        base = self.tmp / "swap"
        src = base / "kit" / "fleet-kit"
        src.mkdir(parents=True)
        for d in (base, base / "kit", src):
            os.chmod(d, 0o755)
        upd = src / "update-fedora.sh"
        upd.write_text('#!/usr/bin/env bash\necho "UPDATER ran=$0"\n', encoding="utf-8")
        upd.chmod(0o755)
        (base / "via").symlink_to(base / "kit")
        w = self.wrapper_for(base / "via" / "fleet-kit")
        r = subprocess.run(["bash", str(w), "--dry-run"], cwd=self.tmp, check=False,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, f"UPDATER ran={os.path.realpath(upd)}\n")
        self.assertNotIn("/via/", r.stdout)

    def test_the_wrapper_refuses_a_kit_with_a_link_in_it(self):
        """A symbolic link inside the kit is refused whoever owns it and
        wherever it leads: the ownership check cannot see past it, and the
        repair the wrapper prints (chown -R, chmod -R) leaves it in place."""
        base = self.tmp / "linked"
        src = base / "kit" / "fleet-kit"
        (src / "fleet").mkdir(parents=True)
        for d in (base, base / "kit", src, src / "fleet"):
            os.chmod(d, 0o755)
        upd = src / "update-fedora.sh"
        upd.write_text('#!/usr/bin/env bash\necho "UPDATER args=$*"\n', encoding="utf-8")
        upd.chmod(0o755)
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        w = self.wrapper_for(src)
        for link, target in ((src / "fleet" / "bin", elsewhere), (src / "extra.sh", upd)):
            with self.subTest(link=link.name):
                link.symlink_to(target)
                try:
                    r = subprocess.run(["bash", str(w), "--dry-run"], cwd=self.tmp, check=False,
                                       capture_output=True, text=True)
                finally:
                    link.unlink()
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("is a symbolic link", r.stderr)
                self.assertNotIn("UPDATER args", r.stdout)
        r = subprocess.run(["bash", str(w), "--dry-run"], cwd=self.tmp, check=False, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_purge_that_cannot_remove_the_account_says_so(self):
        """userdel's failure is reported and the purge exits non-zero; it used
        to be swallowed and the account reported removed (Prime guardrail
        15202779)."""
        inst = (ROOT / "fleet-kit" / "install-fedora.sh").read_text(encoding="utf-8")
        self.assertNotIn('userdel "$FLEET_USER" 2>/dev/null || true', inst)
        self.assertIn('userdel_err="$(userdel "$FLEET_USER" 2>&1)"', inst)
        self.assertIn("was NOT removed", inst)
        self.assertIn('[ -z "${PURGE_FAILED:-}" ] || bail 1', inst)

    def test_the_installer_refuses_a_kit_path_with_shell_characters(self):
        """And the installer will not start from such a path at all."""
        for name in ('kit$(touch PWNED)', 'kit`id`', 'k"it', "k it", "k;it"):
            with self.subTest(name=name):
                src = self.tmp / name / "fleet-kit"
                src.mkdir(parents=True)
                shutil.copy(ROOT / "fleet-kit" / "install-fedora.sh", src / "install-fedora.sh")
                r = subprocess.run(["bash", str(src / "install-fedora.sh"), "--dry-run"], cwd=self.tmp,
                                   check=False, capture_output=True, text=True,
                                   env={"PATH": os.environ["PATH"], "HOME": str(self.tmp)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("REFUSING: the kit is at a path with characters", r.stderr)
                self.assertNotIn("PARTIALLY installed", r.stderr)
                self.assertFalse((self.tmp / "PWNED").exists())

    def test_rollback_refuses_a_restore_target_that_is_a_link(self):
        """A symlink at the code, config or unit directory, or at a directory
        above one of them, is refused before anything is extracted, so root's
        tar cannot follow it elsewhere (Prime threat 14508222)."""
        self.publish("two", tag="v1.1")
        self.assertEqual(self.run_update("--for-real").returncode, 0)
        b = self.root
        for target in ("opt/cti-agent", "opt", "etc/cti-agent", "etc/systemd/system", "etc/systemd"):
            with self.subTest(target=target):
                victim = self.tmp / "victim"
                shutil.rmtree(victim, True)
                victim.mkdir()
                (victim / "keep").write_text("keep me\n")
                real = b / target
                moved = self.tmp / "moved"
                shutil.rmtree(moved, True)
                real.rename(moved)
                # What the link points at holds the real tree, so only the link differs.
                shutil.copytree(moved, victim, dirs_exist_ok=True)
                real.symlink_to(victim)
                try:
                    r = self.run_update("--rollback", "--for-real")
                    self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                    self.assertIn("is a symbolic link", r.stderr)
                    self.assertEqual((victim / "keep").read_text(), "keep me\n")
                    self.assertEqual(git(self.kit, "describe", "--tags").strip(), "v1.1", "the kit was reset anyway")
                finally:
                    real.unlink()
                    moved.rename(real)

    def test_a_linked_state_folder_stops_only_a_rollback_that_restores_the_database(self):
        """A hand rollback leaves the database alone, so a state folder moved
        behind a link does not stop it; a failed install's rollback puts the
        database back, so there the link is refused."""
        b = self.root
        state = b / "var/lib/cti-agent/state"
        moved = self.tmp / "state-elsewhere"
        state.rename(moved)
        state.symlink_to(moved)
        # Hand rollback (no database): goes ahead.
        self.publish("two", tag="v1.1")
        self.assertEqual(self.run_update("--for-real").returncode, 0)
        (b / "opt/cti-agent/bin/cti-scout").write_text("new binary\n")
        r = self.run_update("--rollback", "--for-real")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((b / "opt/cti-agent/bin/cti-scout").read_text(), "old binary\n")
        # A failed install (database restored): refused at the link.
        p = self.tmp / "other-bad"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(p)], check=True)
        (p / "fleet-kit" / "install-fedora.sh").write_text("#!/usr/bin/env bash\nexit 7\n", encoding="utf-8")
        git(p, "add", "-A")
        git(p, "commit", "-q", "-m", "bad")
        git(p, "push", "-q", "origin", "main")
        r = self.run_update("--for-real")
        self.assertEqual(r.returncode, 7, r.stdout + r.stderr)
        self.assertIn("var/lib/cti-agent/state: it, or a directory above it, is a symbolic link", r.stderr)
        self.assertIn("the rollback did not finish", r.stderr)

    def test_a_test_root_is_refused_when_running_as_root(self):
        """CTI_UPDATE_ROOT is a test hook: a root run refuses it, checked on
        bash's own EUID so no variable can talk it round (Prime threat 14508222)."""
        src = (ROOT / "fleet-kit" / "update-fedora.sh").read_text(encoding="utf-8")
        self.assertRegex(src, r'if \[ -n "\$R" \]; then\n  if \[ "\$EUID" = 0 \]; then')
        if os.geteuid() == 0:
            r = self.run_update("--dry-run")
        elif shutil.which("unshare") and subprocess.run(["unshare", "-r", "true"], check=False, capture_output=True).returncode == 0:
            r = subprocess.run(
                ["unshare", "-r", "bash", str(self.kit / "fleet-kit" / "update-fedora.sh"), "--rollback", "--dry-run"],
                check=False, capture_output=True, text=True,
                env={"PATH": os.environ["PATH"], "HOME": str(self.tmp), "CTI_UPDATE_ROOT": str(self.root)})
        else:
            self.skipTest("needs root or an unprivileged user namespace to run as uid 0")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("CTI_UPDATE_ROOT is for the tests", r.stderr)

    def test_a_test_root_that_is_not_a_directory_is_refused(self):
        r = subprocess.run(
            ["bash", str(self.kit / "fleet-kit" / "update-fedora.sh"), "--dry-run"],
            check=False, capture_output=True, text=True,
            env={"PATH": os.environ["PATH"], "HOME": str(self.tmp), "FLEET_UPDATE_UID": "0",
                 "CTI_UPDATE_ROOT": str(self.tmp / "nowhere")})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("CTI_UPDATE_ROOT is not a directory", r.stderr)


class UpdateDocsAndCompletion(unittest.TestCase):
    """cti-agent-update is not in the command manifest (the cti-agent wrapper
    does not run it), so nothing generated keeps its man page and completions
    in step with it. This does: the flags update-fedora.sh takes are exactly
    the ones the page and both completions offer."""

    SHARE = ROOT / "fleet-kit" / "fleet" / "share"

    def flags(self):
        src = (ROOT / "fleet-kit" / "update-fedora.sh").read_text(encoding="utf-8")
        return set(re.findall(r"^\s*(--[a-z-]+)\)\s", src, re.M))

    def test_the_updater_has_the_two_modes_and_rollback(self):
        self.assertEqual(self.flags(), {"--dry-run", "--for-real", "--rollback"})

    def test_the_man_page_documents_every_flag(self):
        page = (ROOT / "man" / "man1" / "cti-agent-update.1").read_text(encoding="utf-8").replace("\\-", "-")
        for f in self.flags() | {"--uninstall", "--purge"}:
            self.assertRegex(page, r"(?<![\w-])" + re.escape(f) + r"(?![\w-])", f)

    def test_both_completions_offer_exactly_the_updater_flags(self):
        for name in ("cti-agent-update.bash", "_cti-agent-update"):
            with self.subTest(file=name):
                text = (self.SHARE / name).read_text(encoding="utf-8")
                code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
                self.assertEqual(set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", code)), self.flags())

    def test_the_completions_are_valid_shell(self):
        for name, shell in (("cti-agent-update.bash", "bash"), ("_cti-agent-update", "zsh")):
            with self.subTest(file=name):
                if shutil.which(shell) is None:
                    self.skipTest(f"no {shell} here")
                r = subprocess.run([shell, "-n", str(self.SHARE / name)],
                                   check=False, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_bash_completion_offers_one_mode_and_then_nothing(self):
        if shutil.which("bash") is None:
            self.skipTest("no bash here")
        script = (f'source "{self.SHARE / "cti-agent-update.bash"}"\n'
                  't(){ COMP_WORDS=("$@"); COMP_CWORD=$(( $# - 1 )); COMP_TYPE=9; '
                  '_cti_agent_update 2>/dev/null; echo "${#COMPREPLY[@]} ${COMPREPLY[0]%% *}"; }\n'
                  't cti-agent-update ""; t cti-agent-update --f; t cti-agent-update --dry-run ""\n')
        r = subprocess.run(["bash", "-c", script], check=True, capture_output=True, text=True)
        self.assertEqual(r.stdout.split("\n")[:3], ["3 --dry-run", "1 --for-real", "0 "])

    def test_the_installer_installs_and_removes_them(self):
        inst = (ROOT / "fleet-kit" / "install-fedora.sh").read_text(encoding="utf-8")
        for name, dest in (("cti-agent-update.bash", "/usr/share/bash-completion/completions/cti-agent-update"),
                           ("_cti-agent-update", "/usr/share/zsh/site-functions/_cti-agent-update")):
            self.assertIn(f'"$SRC/fleet/share/{name}" {dest}', inst)
            self.assertGreaterEqual(inst.count(dest), 3, f"{dest}: installed, relabelled and removed")



class InstallerSaysHow(unittest.TestCase):
    """install-fedora.sh has no default: with no mode it prints usage, exits 2
    and touches nothing. Runs without root, because the refusal comes first."""
    SCRIPT = ROOT / "fleet-kit" / "install-fedora.sh"

    def run_installer(self, *args):
        return subprocess.run(["bash", str(self.SCRIPT), *args], check=False, capture_output=True,
                              text=True, env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})

    def test_no_mode_exits_2_with_usage_and_no_scare(self):
        for args in ((), ("--uninstall",), ("--purge",)):
            with self.subTest(args=args):
                r = self.run_installer(*args)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("say how to run it", r.stderr)
                self.assertIn("--dry-run", r.stderr)
                self.assertIn("--for-real", r.stderr)
                self.assertNotIn("PARTIALLY", r.stderr)
                self.assertNotIn("run with sudo", r.stdout + r.stderr)

    def test_contradictory_modes_are_refused(self):
        r = self.run_installer("--dry-run", "--for-real")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("contradict", r.stderr)

    def test_help_needs_no_mode_and_names_for_real(self):
        r = self.run_installer("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--for-real", r.stdout)

    def test_uninstall_dry_run_removes_nothing(self):
        r = self.run_installer("--uninstall", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("nothing was removed", r.stdout)

    def test_every_caller_in_the_tree_passes_a_mode(self):
        """Any line that runs the installer (not just names it) says --for-real
        or --dry-run, or is the updater's exec."""
        run = re.compile(r"(sudo\s+|exec\s+)\S*install-fedora\.sh(?P<rest>[^\n`]*)")
        guides = sorted((ROOT / "docs" / "guides").glob("*.md")) + sorted((ROOT / "docs" / "lanes").glob("*.md"))
        self.assertTrue(guides, "the RUNBOOK's guides moved")
        for f in [ROOT / "RUNBOOK.md", *guides, ROOT / "INSTALL.md", ROOT / "fleet-kit" / "README.md", ROOT / "fleet-kit" / "update-fedora.sh",
                  ROOT / "fleet-kit" / "stop-fedora.sh", ROOT / "fleet-kit" / "install-fedora.sh"]:
            for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                m = run.search(line)
                if m and "--help" not in line:
                    with self.subTest(file=f.name, line=n):
                        self.assertRegex(m.group("rest"), r"--(for-real|dry-run)", line)


if __name__ == "__main__":
    unittest.main()
