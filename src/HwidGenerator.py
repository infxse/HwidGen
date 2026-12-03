import platform
import re
import subprocess
from hashlib import sha256


class HWIDError(Exception):
    pass


class HWIDGenerator:
    @staticmethod
    def get_hwid() -> str:
        system = platform.system()
        if "Windows" == system:
            return HWIDGenerator._get_windows_hwid()
        elif "Darwin" == system:
            return HWIDGenerator._get_mac_hwid()
        elif "Linux" == system:
            return HWIDGenerator._get_linux_hwid()
        else:
            raise NotImplementedError(f"Unsupported OS: {system}")

    @staticmethod
    def _get_windows_hwid() -> str:
        import winreg

        script = (
            "$cpu = (Get-CimInstance Win32_Processor).ProcessorId;"
            "$vol = (Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\").VolumeSerialNumber;"
            'Write-Output "$cpu`n$vol"'
        )
        output = (
            subprocess.check_output(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                creationflags=0x08000000,  # CREATE_NO_WINDOW
            )
            .decode()
            .strip()
            .splitlines()
        )
        cpu_id = output[0].strip().encode()
        drive_serial = output[1].strip().encode()

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
        ) as key:
            machine_guid = winreg.QueryValueEx(key, "MachineGuid")[0].encode()

        return sha256(cpu_id + drive_serial + machine_guid).hexdigest()

    @staticmethod
    def _get_mac_hwid() -> str:
        ioreg_out = subprocess.check_output(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]
        ).decode()

        uuid_match = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', ioreg_out)
        if not uuid_match:
            raise HWIDError("Could not find IOPlatformUUID in ioreg output")
        platform_uuid = uuid_match.group(1).encode()

        serial_match = re.search(r'"IOPlatformSerialNumber"\s*=\s*"([^"]+)"', ioreg_out)
        if not serial_match:
            raise HWIDError("Could not find IOPlatformSerialNumber in ioreg output")
        platform_serial = serial_match.group(1).encode()

        diskutil_out = subprocess.check_output(
            ["diskutil", "info", "/"]
        ).decode()
        for line in diskutil_out.splitlines():
            if "Volume UUID" in line:
                volume_uuid = line.split()[-1].encode()
                break
        else:
            raise HWIDError("Could not find Volume UUID in diskutil output")

        return sha256(platform_uuid + platform_serial + volume_uuid).hexdigest()

    @staticmethod
    def _get_linux_hwid() -> str:
        with open("/etc/machine-id", "rb") as f:
            cpu_id = f.read().strip()

        primary_disk = (
            subprocess.check_output(
                'lsblk -rno NAME,TYPE -s $(findmnt -n -o SOURCE /) | awk \'$2=="disk" {print "/dev/"$1; exit}\'',
                shell=True,
            )
            .strip()
            .decode()
        )
        if not primary_disk:
            raise HWIDError("No primary disk detected")

        serial = subprocess.check_output(
            ["lsblk", "-o", "SERIAL", "-d", "-n", primary_disk]
        ).strip()
        if not serial:
            raise HWIDError("Could not read disk serial — may require elevated privileges")

        ptuuid = subprocess.check_output(
            ["lsblk", "-o", "PTUUID", "-d", "-n", primary_disk]
        ).strip()
        if not ptuuid:
            raise HWIDError("Could not read partition UUID — unsupported disk configuration")

        return sha256(cpu_id + ptuuid + serial).hexdigest()


if __name__ == "__main__":
    print(HWIDGenerator.get_hwid())
