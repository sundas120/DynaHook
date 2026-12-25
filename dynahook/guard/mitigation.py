"""Opt-in mitigation ladder (G4). Off by default; assisted runs are
labelled in the report. Defense bypass only with --bypass-defenses."""
import secrets, string
def random_name(prefix="lib", suffix=".so"):
    rand = "".join(secrets.choice(string.ascii_lowercase) for _ in range(8))
    return f"{prefix}{rand}{suffix}"
def ladder(reason):
    steps = ["randomize_agent_and_socket_names", "hide_agent_from_proc_maps"]
    if reason == "root_detected":
        steps.append("hide_su_paths")
    if reason == "emulator_detected":
        steps.append("spoof_build_properties")
    steps.append("report_blocked_recommend_kernel_approach")
    return steps
