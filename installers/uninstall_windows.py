from pathlib import Path
import winreg


HOST_NAME = "com.kb231.native_sign_bridge"

BROWSER_REGISTRY_KEYS = (
    rf"Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}",
    rf"Software\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}",
)


def remove_registry_keys() -> list[str]:
    removed_paths: list[str] = []

    for subkey in BROWSER_REGISTRY_KEYS:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey)
            removed_paths.append(rf"HKCU\{subkey}")
        except FileNotFoundError:
            continue

    return removed_paths


def remove_generated_manifest(project_root: Path) -> bool:
    manifest_path = project_root / "native_host" / f"{HOST_NAME}.json"

    if manifest_path.is_file():
        manifest_path.unlink()
        return True

    return False


def main() -> None:
    project_root = Path(__file__).resolve().parent.parent
    removed_keys = remove_registry_keys()
    manifest_deleted = remove_generated_manifest(project_root)

    for key_path in removed_keys:
        print(f"Removed registry key: {key_path}")

    if not removed_keys:
        print("No registered HKCU keys found.")

    if manifest_deleted:
        print("Removed generated host manifest JSON.")


if __name__ == "__main__":
    main()