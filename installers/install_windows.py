import argparse
import json
from pathlib import Path
import re
import winreg


HOST_NAME = "com.kb231.native_sign_bridge"
HOST_DESCRIPTION = "Native Sign Bridge Prototype Host"
EXTENSION_ID_PATTERN = re.compile(r"^[a-p]{32}$")

BROWSER_REGISTRY_KEYS = (
    rf"Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}",
    rf"Software\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}",
)


def validate_extension_id(raw_extension_id: str) -> str:
    normalized = raw_extension_id.strip().lower()

    if not EXTENSION_ID_PATTERN.fullmatch(normalized):
        raise ValueError(
            "Extension ID must consist of 32 lowercase characters ('a' through 'p')"
        )

    return normalized


def write_host_manifest(project_root: Path, extension_id: str) -> Path:
    launcher_path = (project_root / "native_host" / "run_host.cmd").resolve()

    if not launcher_path.is_file():
        raise FileNotFoundError(f"Host launcher not found: {launcher_path}")

    manifest_path = (project_root / "native_host" / f"{HOST_NAME}.json").resolve()
    manifest_body = {
        "name": HOST_NAME,
        "description": HOST_DESCRIPTION,
        "path": str(launcher_path),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{extension_id}/"],
    }
    manifest_path.write_text(
        json.dumps(manifest_body, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest_path


def register_in_windows_registry(manifest_path: Path) -> list[str]:
    registered_paths: list[str] = []

    for subkey in BROWSER_REGISTRY_KEYS:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, subkey) as key_handle:
            winreg.SetValueEx(
                key_handle,
                "",
                0,
                winreg.REG_SZ,
                str(manifest_path),
            )
        registered_paths.append(rf"HKCU\{subkey}")

    return registered_paths


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Register Native Sign Bridge host in Windows HKCU registry."
    )
    parser.add_argument(
        "--extension-id",
        help="32-character Chromium extension ID from chrome://extensions",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_arguments()
    raw_extension_id = args.extension_id or input(
        "Enter 32-character Chromium Extension ID: "
    )
    extension_id = validate_extension_id(raw_extension_id)

    project_root = Path(__file__).resolve().parent.parent
    manifest_path = write_host_manifest(project_root, extension_id)
    registered_keys = register_in_windows_registry(manifest_path)

    print(f"Host manifest created: {manifest_path}")
    for key_path in registered_keys:
        print(f"Registered key: {key_path}")


if __name__ == "__main__":
    main()