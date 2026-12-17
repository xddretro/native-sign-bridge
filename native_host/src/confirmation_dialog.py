from dataclasses import dataclass
import tkinter
from tkinter import ttk

from native_host.src.certificate_store import CertificateSummary
from native_host.src.cms_service import PAYLOAD_MODE_SHA256_HASH


MAX_TEXT_PREVIEW_CHARS = 2000
MAX_BINARY_PREVIEW_BYTES = 128


@dataclass(frozen=True)
class SigningConfirmationContext:
    origin: str
    document_name: str
    payload_mode: str
    target_bytes: bytes
    sha256_hex: str
    certificate: CertificateSummary


@dataclass(frozen=True)
class ConfirmationDecision:
    is_confirmed: bool
    pin_code: str | None = None


def build_preview_text(payload_mode: str, target_bytes: bytes) -> str:
    if payload_mode == PAYLOAD_MODE_SHA256_HASH:
        return (
            "ВНИМАНИЕ: Нативному хосту передан только SHA-256 хэш.\n"
            "Исходный документ не передавался и недоступен для просмотра.\n"
            "Подтверждайте подпись только при доверии к сайту-инициатору."
        )

    try:
        decoded_text = target_bytes.decode("utf-8")
    except UnicodeDecodeError:
        hex_sample = target_bytes[:MAX_BINARY_PREVIEW_BYTES].hex(" ")
        return (
            f"[Бинарный документ, размер: {len(target_bytes)} байт]\n"
            f"Первые байты (HEX): {hex_sample}"
        )

    if len(decoded_text) > MAX_TEXT_PREVIEW_CHARS:
        snippet = decoded_text[:MAX_TEXT_PREVIEW_CHARS]
        return f"{snippet}\n\n... [показаны первые {MAX_TEXT_PREVIEW_CHARS} символов]"

    return decoded_text


def _describe_payload_mode(payload_mode: str, byte_length: int) -> str:
    if payload_mode == PAYLOAD_MODE_SHA256_HASH:
        return "Подписание хэша SHA-256 (без передачи файла)"

    return f"Полный документ ({byte_length} байт)"


def _create_dialog_window() -> tkinter.Tk:
    window = tkinter.Tk()
    window.title("Подтверждение подписания — Native Sign Bridge (Прототип)")
    window.resizable(False, False)
    window.attributes("-topmost", True)
    return window


def _add_metadata_row(
    parent: ttk.Frame,
    row_index: int,
    label_text: str,
    value_text: str,
) -> None:
    title_label = ttk.Label(parent, text=label_text, font=("Segoe UI", 9, "bold"))
    title_label.grid(row=row_index, column=0, sticky="nw", padx=(0, 10), pady=2)

    value_label = ttk.Label(parent, text=value_text, wraplength=410)
    value_label.grid(row=row_index, column=1, sticky="nw", pady=2)


def _build_metadata_section(
    parent: ttk.Frame,
    context: SigningConfirmationContext,
) -> None:
    metadata_frame = ttk.LabelFrame(parent, text="Параметры операции", padding=10)
    metadata_frame.pack(fill="x", pady=(0, 8))

    certificate_label = (
        f"{context.certificate.subject_common_name} "
        f"({context.certificate.key_algorithm})"
    )
    mode_label = _describe_payload_mode(
        context.payload_mode,
        len(context.target_bytes),
    )

    _add_metadata_row(metadata_frame, 0, "Сайт (Origin):", context.origin)
    _add_metadata_row(metadata_frame, 1, "Документ:", context.document_name)
    _add_metadata_row(metadata_frame, 2, "Режим:", mode_label)
    _add_metadata_row(metadata_frame, 3, "SHA-256:", context.sha256_hex)
    _add_metadata_row(metadata_frame, 4, "Сертификат:", certificate_label)
    _add_metadata_row(
        metadata_frame,
        5,
        "Отпечаток:",
        context.certificate.thumbprint,
    )


def _build_preview_section(
    parent: ttk.Frame,
    context: SigningConfirmationContext,
) -> None:
    section_title = (
        "Предупреждение безопасности"
        if context.payload_mode == PAYLOAD_MODE_SHA256_HASH
        else "Предпросмотр подписываемых данных"
    )
    preview_frame = ttk.LabelFrame(parent, text=section_title, padding=10)
    preview_frame.pack(fill="both", expand=True, pady=(0, 8))

    text_widget = tkinter.Text(
        preview_frame,
        height=7,
        width=64,
        wrap="word",
        font=("Consolas", 9),
    )
    scrollbar = ttk.Scrollbar(
        preview_frame,
        orient="vertical",
        command=text_widget.yview,
    )
    text_widget.configure(yscrollcommand=scrollbar.set)
    text_widget.insert("1.0", build_preview_text(context.payload_mode, context.target_bytes))
    text_widget.configure(state="disabled")

    text_widget.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")


class _ConfirmationDialogController:
    def __init__(self, context: SigningConfirmationContext) -> None:
        self._context = context
        self._decision = ConfirmationDecision(is_confirmed=False)
        self._window = _create_dialog_window()
        self._pin_variable = tkinter.StringVar(master=self._window)
        self._error_variable = tkinter.StringVar(master=self._window)

    def run(self) -> ConfirmationDecision:
        container = ttk.Frame(self._window, padding=14)
        container.pack(fill="both", expand=True)

        disclaimer = ttk.Label(
            container,
            text="Учебный прототип электронной подписи (не является сертифицированным СКЗИ)",
            foreground="#555555",
        )
        disclaimer.pack(anchor="w", pady=(0, 8))

        _build_metadata_section(container, self._context)
        _build_preview_section(container, self._context)
        pin_entry = self._build_pin_and_actions(container)

        self._finalize_window_placement(pin_entry)
        self._window.mainloop()
        return self._decision

    def _build_pin_and_actions(self, parent: ttk.Frame) -> ttk.Entry:
        pin_frame = ttk.Frame(parent)
        pin_frame.pack(fill="x", pady=(4, 4))

        ttk.Label(pin_frame, text="PIN-код контейнера PKCS#12:").pack(side="left")
        pin_entry = ttk.Entry(
            pin_frame,
            textvariable=self._pin_variable,
            show="*",
            width=24,
        )
        pin_entry.pack(side="left", padx=(10, 0))

        error_label = tkinter.Label(
            parent,
            textvariable=self._error_variable,
            fg="#b91c1c",
        )
        error_label.pack(anchor="w")

        buttons_frame = ttk.Frame(parent)
        buttons_frame.pack(fill="x", pady=(8, 0))
        ttk.Button(buttons_frame, text="Подписать", command=self._confirm).pack(
            side="right",
            padx=(8, 0),
        )
        ttk.Button(buttons_frame, text="Отмена", command=self._cancel).pack(side="right")
        return pin_entry

    def _finalize_window_placement(self, pin_entry: ttk.Entry) -> None:
        self._window.protocol("WM_DELETE_WINDOW", self._cancel)
        self._window.bind("<Return>", self._confirm)
        self._window.bind("<Escape>", self._cancel)
        self._window.update_idletasks()

        try:
            self._window.eval("tk::PlaceWindow . center")
        except tkinter.TclError:
            pass

        self._window.lift()
        self._window.focus_force()
        pin_entry.focus_set()

    def _confirm(self, _event: object = None) -> None:
        pin_value = self._pin_variable.get()

        if not pin_value:
            self._error_variable.set("Введите PIN-код контейнера")
            return

        self._decision = ConfirmationDecision(is_confirmed=True, pin_code=pin_value)
        self._window.destroy()

    def _cancel(self, _event: object = None) -> None:
        self._decision = ConfirmationDecision(is_confirmed=False)
        self._window.destroy()


def prompt_signing_confirmation(
    context: SigningConfirmationContext,
) -> ConfirmationDecision:
    controller = _ConfirmationDialogController(context)
    return controller.run()