import subprocess

def disk_usage():
    return subprocess.run(["df", "-h"], capture_output=True, check=False)
