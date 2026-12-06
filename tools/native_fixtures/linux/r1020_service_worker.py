"""VM only; native systemd as PID1 plus shared two-scope file-only engine."""
import os, pathlib, re, runpy, subprocess
assert os.geteuid()==0,"R1020_NOT_ROOT_IN_GUEST"
assert pathlib.Path("/proc/1/comm").read_text().strip()=="systemd","R1020_PID1_NOT_SYSTEMD"
inv=os.environ.get("INVOCATION_ID","")
assert re.fullmatch(r"[a-f0-9]{32}",inv), "R1020_SYSTEMD_INVOCATION_ID_MISSING"
cg=pathlib.Path("/proc/self/cgroup").read_text()
assert "dim-r1020-managed-code.service" in cg, ("R1020_UNIT_CGROUP_DRIFT",cg)
print("R1020_ACTUAL_SYSTEMD_ROOT_SERVICE_SUPERVISOR_VERIFIED",flush=True)
runpy.run_path("/opt/dim/guest_roundtrip.py",run_name="__main__")
