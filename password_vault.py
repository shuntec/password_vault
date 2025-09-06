# password_vault.py
# ------------------------------------------------------------
# Tkinterで動作するローカル用パスワードマネージャ
# - Fernet（対称鍵暗号）で vault.enc を暗号化保存
# - 鍵は「マスターパスワード」から PBKDF2-HMAC(SHA256) で導出
# - vault.meta に salt と KDF反復回数を保存
# - UIは「登録」「一覧」タブ + 動的カテゴリタブ
# - 一覧/カテゴリタブでドラッグ＆ドロップで並び替え可能（order で保持）
# - クリップボードは15秒で自動消去
# ------------------------------------------------------------

import base64
import json
import os
import secrets
import string
import sys
import time
import webbrowser
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog
import tkinter.font as tkfont

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

APP_TITLE = "My Password Vault"
APP_GEOMETRY = "1000x680"
APP_MIN_SIZE = (860, 320)

# メタ情報と暗号化データの保存ファイル名
VAULT_META = "vault.meta"
VAULT_FILE = "vault.enc"

# KDF（鍵導出関数）のデフォルト反復回数
KDF_ITERATIONS_DEFAULT = 390_000

# ラベル未設定時の既定カテゴリ
DEFAULT_CATEGORY = "未分類"


# ====== crypto storage ======
def _derive_key(master_password: str, salt: bytes, iterations: int) -> bytes:
    """マスターパスワード + salt からPBKDF2-HMAC(SHA256)で鍵素材を導出し、Fernet用にBase64URLエンコードする"""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))

def _ensure_meta_exists():
    """初回起動時など meta が無ければ salt と KDF反復回数を作成して保存"""
    if not os.path.exists(VAULT_META):
        salt = os.urandom(16)  # 128bitのランダムsalt
        meta = {"salt": base64.b64encode(salt).decode("ascii"), "kdf_iterations": KDF_ITERATIONS_DEFAULT}
        with open(VAULT_META, "w", encoding="utf-8") as f:
            json.dump(meta, f)

def _load_meta():
    """meta を読み出し、salt(バイナリ) と反復回数を返す"""
    with open(VAULT_META, "r", encoding="utf-8") as f:
        meta = json.load(f)
    return base64.b64decode(meta["salt"]), int(meta.get("kdf_iterations", KDF_ITERATIONS_DEFAULT))

def _load_vault(fernet: Fernet) -> dict:
    """暗号化ファイル vault.enc を復号してJSONを返す。無ければ初期構造を返す"""
    if not os.path.exists(VAULT_FILE):
        return {"entries": [], "categories": [DEFAULT_CATEGORY]}
    with open(VAULT_FILE, "rb") as f:
        enc = f.read()
    data = fernet.decrypt(enc)  # 復号（マスターパスワードが誤っていると InvalidToken）
    obj = json.loads(data.decode("utf-8"))
    # 古いデータ互換: フィールドが無ければ付与
    if "categories" not in obj:
        obj["categories"] = [DEFAULT_CATEGORY]
    if "entries" not in obj:
        obj["entries"] = []
    return obj

def _save_vault(fernet: Fernet, vault: dict):
    """vaultデータをJSON化して暗号化し、vault.enc へ保存"""
    enc = fernet.encrypt(json.dumps(vault, ensure_ascii=False).encode("utf-8"))
    with open(VAULT_FILE, "wb") as f:
        f.write(enc)


# ====== app ======
class VaultApp(tk.Tk):
    """メインアプリケーション（Tk）"""
    def __init__(self):
        super().__init__()
        # ウィンドウの基本設定
        self.title(APP_TITLE)
        self.geometry(APP_GEOMETRY)
        self.minsize(*APP_MIN_SIZE)
        self._center_on_screen()

        # UIフォントをMeiryoに（Windows想定、他環境は失敗しても無視）
        self._apply_meiryo_font()

        # ttkスタイル微調整
        self.style = ttk.Style(self)
        self.style.configure("TButton", padding=(6, 0))  # フィルタ行ボタンをコンパクトに

        # 暗号関連・アプリ状態
        self.fernet = None           # Fernetインスタンス（解錠後にセット）
        self.vault_data = None       # 復号済みの辞書オブジェクト
        self._clipboard_ticket = None  # クリップボード自動消去用のトークン

        # DnD 状態（一覧/カテゴリのTreeview行の並び替え）
        self._drag = {"tree": None, "iid": None, "y": 0, "active": False}
        # Notebook（カテゴリタブ）D&D状態
        self._tab_dnd = {"tab_id": None, "start": None, "dragging": False}

        # メニュー・タブ・ステータスバー構築
        self._build_menu()
        self._build_tabs()
        self._status_var = tk.StringVar(value="Locked")
        self._build_statusbar()

        # 動的カテゴリタブ情報: {cat: {"frame":..., "tree":..., "search_var":..., "del_btn":...}}
        self.category_tabs: dict[str, dict] = {}

        # 起動直後にログインフロー
        self.after(100, self._bootstrap_login)

    # ----- font -----
    def _apply_meiryo_font(self):
        """標準フォントにMeiryoを適用（可能なものだけ）"""
        for name in ("TkDefaultFont", "TkTextFont", "TkFixedFont", "TkMenuFont", "TkHeadingFont", "TkTooltipFont"):
            try:
                f = tkfont.nametofont(name)
                f.configure(family="Meiryo")
            except tk.TclError:
                pass
        try:
            self.option_add("*Font", "Meiryo 10")
        except tk.TclError:
            pass

    # ----- login flow -----
    def _bootstrap_login(self):
        """メタの準備→新規金庫作成 or 既存金庫を解錠→UI初期化"""
        _ensure_meta_exists()
        salt, iterations = _load_meta()

        # vault.enc がまだ無い＝初回→マスターパスワードを新規設定
        if not os.path.exists(VAULT_FILE):
            while True:
                p1 = simpledialog.askstring("Set Master Password", "新しいマスターパスワードを入力してください", show="*")
                if p1 is None: self.destroy(); return
                p2 = simpledialog.askstring("Confirm", "確認のため、もう一度入力してください", show="*")
                if p2 is None: self.destroy(); return
                if p1 != p2:
                    messagebox.showerror("不一致", "入力が一致しません。やり直してください。"); continue
                key = _derive_key(p1, salt, iterations)
                self.fernet = Fernet(key)
                self.vault_data = {"entries": [], "categories": [DEFAULT_CATEGORY]}
                _save_vault(self.fernet, self.vault_data)
                self._set_status("Unlocked (new vault)")
                break
        else:
            # 既存金庫→3回までパスワード入力を試行
            for _ in range(3):
                p = simpledialog.askstring("Unlock", "マスターパスワードを入力してください", show="*")
                if p is None: self.destroy(); return
                try:
                    fer = Fernet(_derive_key(p, salt, iterations))
                    self.vault_data = _load_vault(fer)  # 復号できれば成功
                    self.fernet = fer
                    self._set_status("Unlocked")
                    break
                except InvalidToken:
                    messagebox.showerror("認証失敗", "マスターパスワードが違います。")
            else:
                # 3回失敗
                self.destroy(); return

        # データの整合性を整え、UIを描画
        self._normalize_entries(save_if_changed=True)
        self._refresh_categories_ui()
        self._sync_category_tabs()
        self._populate_tree(query="")
        self._set_status("行をドラッグ＆ドロップで並び替えできます")

    # ----- UI: menu / statusbar -----
    def _build_menu(self):
        """メニューバー作成（エクスポート/インポート/終了）"""
        menubar = tk.Menu(self)
        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(label="インポート（JSON・平文）", command=self._import_plain)
        file_menu.add_command(label="エクスポート（JSON・平文）", command=self._export_plain)
        file_menu.add_separator()
        file_menu.add_command(label="終了 (Ctrl+Q)", command=self._on_close, accelerator="Ctrl+Q")
        menubar.add_cascade(label="File", menu=file_menu)

        self.bind_all("<Control-q>", lambda e: self._on_close())
        self.config(menu=menubar)

    def _build_statusbar(self):
        """下部ステータスバー"""
        bar = ttk.Label(self, textvariable=self._status_var, anchor="w", relief=tk.SUNKEN, padding=(8, 4))
        bar.pack(side=tk.BOTTOM, fill=tk.X)

    # ----- UI: tabs -----
    def _build_tabs(self):
        """Notebook（タブ）を作成。固定の「登録」「一覧」に加え、後からカテゴリタブを追加"""
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill=tk.BOTH, expand=True)

        # Notebook（カテゴリタブ）D&D バインド（「登録」「一覧」は固定）
        self.nb.bind("<ButtonPress-1>", self._on_nb_tab_press)
        self.nb.bind("<B1-Motion>", self._on_nb_tab_motion)
        self.nb.bind("<ButtonRelease-1>", self._on_nb_tab_release)

        # 登録タブ
        self.tab_register = ttk.Frame(self.nb)
        self.nb.add(self.tab_register, text="登録")
        self._build_register_view(self.tab_register)

        # 一覧タブ
        self.tab_list = ttk.Frame(self.nb)
        self.nb.add(self.tab_list, text="一覧")
        self._build_list_view(self.tab_list)

    # ----- 登録タブ -----
    def _build_register_view(self, parent):
        """登録フォーム（サービス名/ユーザID/パスワード/URL/備考 + カテゴリ付与）"""
        root = ttk.Frame(parent, padding=16)
        root.pack(fill=tk.BOTH, expand=True)

        ttk.Label(root, text="パスワード登録", font=("", 16, "bold")).grid(row=0, column=0, columnspan=8, sticky="w", pady=(0, 12))

        # サービス名
        ttk.Label(root, text="サービス名").grid(row=1, column=0, sticky="e", padx=(0, 8), pady=6)
        self.service_var = tk.StringVar()
        ttk.Entry(root, textvariable=self.service_var, width=42).grid(row=1, column=1, columnspan=7, sticky="we", pady=6)

        # ユーザID
        ttk.Label(root, text="ユーザID").grid(row=2, column=0, sticky="e", padx=(0, 8), pady=6)
        self.user_var = tk.StringVar()
        ttk.Entry(root, textvariable=self.user_var, width=42).grid(row=2, column=1, columnspan=7, sticky="we", pady=6)

        # パスワード + 表示切替 + 自動生成
        ttk.Label(root, text="パスワード").grid(row=3, column=0, sticky="e", padx=(0, 8), pady=6)
        self.pass_var = tk.StringVar()
        self.pass_entry = ttk.Entry(root, textvariable=self.pass_var, width=42, show="•")
        self.pass_entry.grid(row=3, column=1, sticky="we", pady=6)

        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(root, text="表示", variable=self.show_var, command=self._toggle_password).grid(row=3, column=2, sticky="w")
        ttk.Button(root, text="自動生成", command=self._generate_password).grid(row=3, column=7, sticky="e")

        # サイトURL（1行）
        ttk.Label(root, text="サイトURL").grid(row=4, column=0, sticky="e", padx=(0, 8), pady=(6, 6))
        self.url_var = tk.StringVar()
        ttk.Entry(root, textvariable=self.url_var).grid(row=4, column=1, columnspan=7, sticky="we", pady=(6, 6))

        # 備考（1行）
        ttk.Label(root, text="備考").grid(row=5, column=0, sticky="e", padx=(0, 8), pady=(6, 6))
        self.note_var = tk.StringVar()
        ttk.Entry(root, textvariable=self.note_var).grid(row=5, column=1, columnspan=7, sticky="we", pady=(6, 6))

        ttk.Separator(root).grid(row=6, column=0, columnspan=8, sticky="we", pady=12)

        # --- カテゴリ UI ---
        ttk.Label(root, text="カテゴリ（複数可）").grid(row=7, column=0, sticky="ne", padx=(0, 8))
        cat_frame = ttk.Frame(root)
        cat_frame.grid(row=7, column=1, columnspan=7, sticky="we")

        # 登録時に付与するカテゴリを複数選択できるリストボックス
        self.cat_listbox = tk.Listbox(cat_frame, selectmode=tk.MULTIPLE, height=8, exportselection=False)
        lsb_scroll = ttk.Scrollbar(cat_frame, orient="vertical", command=self.cat_listbox.yview)
        self.cat_listbox.configure(yscrollcommand=lsb_scroll.set)
        self.cat_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        lsb_scroll.pack(side=tk.LEFT, fill=tk.Y)

        # 右側：カテゴリ追加/削除
        right = ttk.Frame(cat_frame)
        right.pack(side=tk.LEFT, fill=tk.Y, padx=(10, 0))
        ttk.Label(right, text="新規カテゴリ").pack(anchor="w")
        self.new_cat_var = tk.StringVar()
        ttk.Entry(right, textvariable=self.new_cat_var, width=18).pack(anchor="w", pady=(2, 4))
        ttk.Button(right, text="＋追加", command=self._add_category_from_register).pack(anchor="w")

        ttk.Separator(right, orient="horizontal").pack(fill="x", pady=(10, 6))
        ttk.Label(right, text="カテゴリ削除").pack(anchor="w")
        ttk.Button(right, text="レコード削除", command=self._delete_categories_from_register).pack(anchor="w", pady=(2, 0))
        ttk.Label(right, text="※全エントリから除外", foreground="#666").pack(anchor="w", pady=(4, 0))

        ttk.Separator(root).grid(row=8, column=0, columnspan=8, sticky="we", pady=12)

        # 保存ボタン
        self.save_btn = ttk.Button(root, text="保存", command=self._save_entry)
        self.save_btn.grid(row=9, column=7, sticky="e")

        root.columnconfigure(1, weight=1)

    def _toggle_password(self):
        """登録フォームのパスワード欄の表示/マスク切り替え"""
        self.pass_entry.config(show="" if self.show_var.get() else "•")

    def _generate_password(self):
        """ランダムな強力パスワードを自動生成して入力欄にセット"""
        length = secrets.choice(range(12, 21))
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}"
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        self.pass_var.set(pw)
        self._set_status("Generated")

    def _save_entry(self):
        """登録フォームの内容をエントリとして保存（暗号化ファイルに追記）"""
        if self.fernet is None or self.vault_data is None:
            messagebox.showwarning("ロック中", "Vault がロックされています。"); return

        # 入力取り出し
        service = self.service_var.get().strip()
        user = self.user_var.get().strip()
        pw = self.pass_var.get()
        url = (self.url_var.get() or "").strip()
        note = (self.note_var.get() or "").strip()

        # 必須チェック
        if not user or not pw:
            messagebox.showerror("入力不足", "ユーザIDとパスワードは必須です。"); return

        # 付与するカテゴリ（未選択なら「未分類」）
        all_cats = self.vault_data.get("categories", [DEFAULT_CATEGORY])
        selected_idx = self.cat_listbox.curselection()
        labels = [all_cats[i] for i in selected_idx] if selected_idx else [DEFAULT_CATEGORY]

        # 既存の order の最大値を探し +1 を新規エントリに付与（=常に末尾に追加）
        existing_orders = []
        for e in self.vault_data.get("entries", []):
            try:
                existing_orders.append(int(e.get("order")))
            except Exception:
                pass
        max_order = max(existing_orders) if existing_orders else (len(self.vault_data.get("entries", [])) - 1)

        # 新規エントリ生成
        entry = {
            "id": secrets.token_hex(16),     # 一意ID
            "service": service,
            "user": user,
            "password": pw,
            "url": url,
            "note": note,
            "created_at": int(time.time()),
            "labels": sorted(set(labels)),
            "order": int(max_order) + 1,
        }

        # 最新データを再読込しマージ（同時編集の軽い保険）
        try:
            current = _load_vault(self.fernet)
        except InvalidToken:
            messagebox.showerror("復号エラー", "Vault の復号に失敗しました。再起動してください。"); return

        current.setdefault("entries", []).append(entry)
        if "categories" not in current:
            current["categories"] = [DEFAULT_CATEGORY]
        current["categories"] = self._unique(current["categories"])

        # 保存＆フォーム初期化
        _save_vault(self.fernet, current)
        self.vault_data = current

        self.pass_var.set(""); self.user_var.set(""); self.service_var.set("")
        self.url_var.set(""); self.note_var.set("")
        self._set_status("Saved")
        messagebox.showinfo("保存完了", "パスワードを保存しました。")

        # UI更新
        self._refresh_categories_ui()
        self._sync_category_tabs()
        self._refresh_all_category_tabs()
        self._populate_tree(self.search_var.get().strip() if hasattr(self, "search_var") else "")

    def _add_category_from_register(self):
        """登録タブ右ペインからカテゴリを追加"""
        name = (self.new_cat_var.get() or "").strip()
        if not name:
            messagebox.showwarning("入力不足", "カテゴリ名を入力してください。"); return
        self._add_category(name)
        self.new_cat_var.set("")
        self._refresh_categories_ui(select_name=name)
        self._sync_category_tabs()

    # ----- 一覧タブ -----
    def _build_list_view(self, parent):
        """一覧タブ（検索/カテゴリ付け替え/URL更新/削除 + DnD並び替え）"""
        wrapper = ttk.Frame(parent, padding=12)
        wrapper.pack(fill=tk.BOTH, expand=True)

        # 1行目：検索 + 選択にカテゴリ追加
        row1 = ttk.Frame(wrapper)
        row1.pack(fill=tk.X, pady=(0, 6))

        ttk.Label(row1, text="検索:").pack(side=tk.LEFT, padx=(0, 6))
        self.search_var = tk.StringVar()
        ttk.Entry(row1, textvariable=self.search_var, width=32).pack(side=tk.LEFT)
        ttk.Button(row1, text="検索",
                   command=lambda: self._populate_tree(self.search_var.get().strip())
                   ).pack(side=tk.LEFT, padx=6)

        ttk.Label(row1, text="カテゴリ追加:").pack(side=tk.LEFT, padx=(12, 4))
        self.add_cat_var = tk.StringVar()
        self.add_cat_combo = ttk.Combobox(row1, textvariable=self.add_cat_var, state="readonly", width=16)
        self.add_cat_combo.pack(side=tk.LEFT, padx=(0, 4))
        self.add_cat_btn = ttk.Button(row1, text="追加", command=self._add_selected_to_category, state="disabled")
        self.add_cat_btn.pack(side=tk.LEFT)

        # 2行目：カテゴリ削除（グローバル） + 選択から除外 + URL追加/更新 + 選択削除
        row2 = ttk.Frame(wrapper)
        row2.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(row2, text="カテゴリ削除:").pack(side=tk.LEFT, padx=(0, 4))
        self.del_cat_var = tk.StringVar()
        self.del_cat_combo = ttk.Combobox(row2, textvariable=self.del_cat_var, state="readonly", width=16)
        self.del_cat_combo.pack(side=tk.LEFT, padx=(0, 4))
        self.del_cat_btn = ttk.Button(row2, text="カテゴリ削除", command=self._delete_category_global)
        self.del_cat_btn.pack(side=tk.LEFT, padx=(2, 12))

        ttk.Label(row2, text="カテゴリ除外:").pack(side=tk.LEFT, padx=(0, 4))
        self.remove_cat_var = tk.StringVar()
        self.remove_cat_combo = ttk.Combobox(row2, textvariable=self.remove_cat_var, state="readonly", width=16)
        self.remove_cat_combo.pack(side=tk.LEFT, padx=(0, 4))
        self.remove_cat_btn = ttk.Button(row2, text="除外", command=self._remove_selected_from_category, state="disabled")
        self.remove_cat_btn.pack(side=tk.LEFT, padx=(0, 12))

        # URL追加/更新（選択行のURLを編集）
        self.update_url_btn = ttk.Button(row2, text="URL追加/更新", command=self._add_or_update_url_selected, state="disabled")
        self.update_url_btn.pack(side=tk.LEFT, padx=(0, 12))

        # 選択レコード削除
        self.delete_btn = ttk.Button(row2, text="レコード削除", command=self._delete_selected, state="disabled")
        self.delete_btn.pack(side=tk.LEFT)

        # 中段：Treeview（URL列を備考の左側に追加）
        cols = ("service", "user", "password", "url", "note", "labels")
        self.tree = ttk.Treeview(wrapper, columns=cols, show="headings", selectmode="browse", height=16)
        self.tree.heading("service", text="サービス")
        self.tree.heading("user", text="ユーザID")
        self.tree.heading("password", text="パスワード")
        self.tree.heading("url", text="サイトURL")
        self.tree.heading("note", text="備考")
        self.tree.heading("labels", text="所属カテゴリ")

        # 列幅の初期設定
        self.tree.column("service", width=210)
        self.tree.column("user", width=160)
        self.tree.column("password", width=180)
        self.tree.column("url", width=230)
        self.tree.column("note", width=210)
        self.tree.column("labels", width=180)

        # 縦スクロールバー
        vsb = ttk.Scrollbar(wrapper, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.LEFT, fill=tk.Y)

        # 選択/ダブルクリックでコピー・URL起動
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<Double-1>", self._on_tree_double_click)

        # --- DnD バインド（一覧） ---
        self.tree.bind("<ButtonPress-1>", lambda e, t=self.tree: self._on_tree_button_press(e, t))
        self.tree.bind("<B1-Motion>",      lambda e, t=self.tree: self._on_tree_b1_motion(e, t))
        self.tree.bind("<ButtonRelease-1>",lambda e, t=self.tree: self._on_tree_button_release(e, t))

    def _shorten(self, text: str, maxlen: int = 80) -> str:
        """長い文字列を単一行に整形し、必要なら省略記号を付与"""
        s = (text or "").replace("\r\n", " ").replace("\n", " ").strip()
        if len(s) <= maxlen: return s
        return s[:maxlen - 1] + "…"

    def _populate_tree(self, query: str = ""):
        """一覧Treeviewにデータを読み込み（検索語でフィルタ、order昇順で表示）"""
        if self.fernet is None: return
        try:
            self.vault_data = _load_vault(self.fernet)
        except InvalidToken:
            messagebox.showerror("復号エラー", "Vault の復号に失敗しました。"); return

        # 整合性を正規化（必要に応じて保存）
        self._normalize_entries(save_if_changed=True)

        # いったん全行クリア
        for iid in self.tree.get_children():
            self.tree.delete(iid)

        # order 昇順に並び替えてフィルタ
        entries = list(self.vault_data.get("entries", []))
        entries.sort(key=lambda e: int(e.get("order", 0)))

        q = (query or "").lower()
        filtered = []
        for e in entries:
            service = (e.get("service", "") or "").lower()
            user = (e.get("user", "") or "").lower()
            if q == "" or q in service or q in user:
                filtered.append(e)

        # Treeviewへ挿入（パスワードはマスク表示）
        for e in filtered:
            masked = self._mask_password(e.get("password", ""))
            url_short = self._shorten(e.get("url", ""))
            note_short = self._shorten(e.get("note", ""))
            labels_text = ", ".join(e.get("labels", []))
            self.tree.insert("", tk.END, iid=e["id"],
                             values=(e.get("service", ""), e.get("user", ""), masked, url_short, note_short, labels_text))

        # 選択系UIの有効/無効を更新
        self.add_cat_btn.config(state="normal" if bool(self.tree.get_children()) else "disabled")
        self.remove_cat_combo["values"] = []
        self.remove_cat_var.set("")
        self.remove_cat_btn.config(state="disabled")
        if hasattr(self, "delete_btn"):
            self.delete_btn.config(state="disabled")
        if hasattr(self, "update_url_btn"):
            self.update_url_btn.config(state="disabled")

        # 各種UI再同期
        self._refresh_categories_ui()
        self._sync_category_tabs()
        self._refresh_all_category_tabs()
        status_tail = "(all)" if q == "" else f'(query="{query}")'
        self._set_status(f"Loaded {len(filtered)} items {status_tail}")

    # ---- DnD handlers（共通） ----
    def _on_tree_button_press(self, event, tree: ttk.Treeview, cat: str | None = None):
        """ドラッグ開始位置と対象行を記録"""
        self._drag["tree"] = tree
        self._drag["iid"] = tree.identify_row(event.y)
        self._drag["y"] = event.y
        self._drag["active"] = False

    def _on_tree_b1_motion(self, event, tree: ttk.Treeview):
        """ドラッグ中の見た目の選択更新"""
        if self._drag["tree"] is not tree or not self._drag["iid"]:
            return
        if abs(event.y - self._drag["y"]) > 5:
            self._drag["active"] = True
        row = tree.identify_row(event.y)
        if row:
            tree.selection_set(row)

    def _on_tree_button_release(self, event, tree: ttk.Treeview, cat: str | None = None):
        """ドロップ時に見た目を移動し、orderの永続化を行う"""
        if self._drag["tree"] is not tree or not self._drag["iid"] or not self._drag["active"]:
            self._drag = {"tree": None, "iid": None, "y": 0, "active": False}
            return

        target = tree.identify_row(event.y)
        if not target or target == self._drag["iid"]:
            self._drag = {"tree": None, "iid": None, "y": 0, "active": False}
            return

        # 目標位置のインデックスを取得
        children = list(tree.get_children())
        try:
            to_idx = children.index(target)
        except ValueError:
            self._drag = {"tree": None, "iid": None, "y": 0, "active": False}
            return

        # 見た目の移動（Treeview上）
        try:
            tree.move(self._drag["iid"], "", to_idx)
        except tk.TclError:
            pass

        # 実データの順序に反映
        self._persist_tree_reorder(tree)

        # 状態クリア
        self._drag = {"tree": None, "iid": None, "y": 0, "active": False}

    def _persist_tree_reorder(self, tree: ttk.Treeview):
        """現在の可視並びを vault_data.entries の order にマージして保存"""
        if self.fernet is None or self.vault_data is None:
            return

        visible_new = list(tree.get_children())
        if not visible_new:
            return
        vis_set = set(visible_new)

        # グローバルの order（昇順）を取得
        entries = self.vault_data.get("entries", [])
        try:
            global_ids = [e["id"] for e in sorted(entries, key=lambda x: int(x.get("order", 0)))]
        except Exception:
            # 整合が怪しい場合は正規化してやり直し
            self._normalize_entries(save_if_changed=True)
            entries = self.vault_data.get("entries", [])
            global_ids = [e["id"] for e in sorted(entries, key=lambda x: int(x.get("order", 0)))]

        # 可視行の新順序をグローバル順序へマージ
        it = iter(visible_new)
        merged_ids = []
        for gid in global_ids:
            if gid in vis_set:
                merged_ids.append(next(it))
            else:
                merged_ids.append(gid)

        # orderを0..N-1で再採番
        id_to_entry = {e["id"]: e for e in entries}
        changed = False
        for i, iid in enumerate(merged_ids):
            e = id_to_entry.get(iid)
            if e is not None and int(e.get("order", -1)) != i:
                e["order"] = i
                changed = True

        if changed:
            _save_vault(self.fernet, self.vault_data)
            # 他ビュー更新
            self._refresh_all_category_tabs()
            # 一覧も最新化（現在の検索語を維持）
            if hasattr(self, "search_var"):
                self._populate_tree(self.search_var.get().strip())
            self._set_status("Order updated")

    # ---- ダブルクリック（コピー／URL起動） ----
    def _on_tree_double_click(self, event):
        """一覧タブ：列に応じてID/PW/備考をコピー、URL列ならブラウザ起動"""
        col = self.tree.identify_column(event.x)
        row = self.tree.identify_row(event.y)
        if not row: return
        self.tree.selection_set(row)
        if col == "#2":
            self._copy_selected("user")
        elif col == "#3":
            self._copy_selected("password")
        elif col == "#4":  # URL
            entry = self._find_entry_by_id(row)
            if entry:
                self._open_url(entry.get("url", ""))
        elif col == "#5":  # 備考
            self._copy_selected("note")
        else:
            return

    def _open_url(self, url: str):
        """URL列のダブルクリック時にブラウザで開く（http/https無ければhttps付与）"""
        u = (url or "").strip()
        if not u:
            self._set_status("URLが登録されていません")
            return
        if not (u.startswith("http://") or u.startswith("https://")):
            u = "https://" + u
        try:
            webbrowser.open(u)
            self._set_status("ブラウザを開きました")
        except Exception as e:
            messagebox.showerror("URL起動エラー", f"ブラウザを開けませんでした。\n\n{e}")

    def _on_tree_select(self, _event=None):
        """一覧タブ：選択有無に応じてボタンの有効/無効を更新"""
        has = bool(self.tree.selection())
        self.add_cat_btn.config(state="normal" if has else "disabled")
        if has:
            iid = self.tree.selection()[0]
            entry = self._find_entry_by_id(iid)
            labels = entry.get("labels", []) if entry else []
            self.remove_cat_combo["values"] = labels
            self.remove_cat_var.set(labels[0] if labels else "")
            self.remove_cat_btn.config(state="normal" if labels else "disabled")
        else:
            self.remove_cat_combo["values"] = []
            self.remove_cat_var.set("")
            self.remove_cat_btn.config(state="disabled")

        if hasattr(self, "delete_btn"):
            self.delete_btn.config(state="normal" if has else "disabled")
        if hasattr(self, "update_url_btn"):
            self.update_url_btn.config(state="normal" if has else "disabled")

    # ----- 一覧から URL 追加/更新 -----
    def _add_or_update_url_selected(self):
        """一覧の選択行に対してURLを新規追加/上書き保存し、表示も反映"""
        if self.fernet is None or self.vault_data is None:
            messagebox.showwarning("ロック中", "Vault がロックされています。"); return
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("未選択", "URLを追加・更新するレコードを選択してください。"); return

        iid = sel[0]
        entry = self._find_entry_by_id(iid)
        if not entry:
            messagebox.showerror("エラー", "選択中のレコードが見つかりません。"); return

        current_url = entry.get("url", "")
        new_url = simpledialog.askstring(
            "URL追加/更新",
            "選択中のエントリに設定するサイトURLを入力してください。",
            initialvalue=current_url
        )
        if new_url is None:
            return  # キャンセル
        new_url = new_url.strip()

        if new_url == current_url:
            self._set_status("URLは変更されませんでした")
            return

        # 既存URLがある場合は上書き確認
        if current_url and (new_url != current_url):
            ok = messagebox.askyesno(
                "確認",
                f"既存のURLを上書きします。\n\n現在: {current_url}\n新しいURL: {new_url}\n\nよろしいですか？"
            )
            if not ok:
                return

        # 保存（vault_dataを直接更新→全体保存）
        entry["url"] = new_url
        for i, e in enumerate(self.vault_data["entries"]):
            if e.get("id") == iid:
                self.vault_data["entries"][i] = entry
                break
        _save_vault(self.fernet, self.vault_data)

        # 一覧表示のURL列を差し替え
        vals = list(self.tree.item(iid, "values"))
        if len(vals) >= 4:
            vals[3] = self._shorten(new_url)
            self.tree.item(iid, values=vals)

        self._refresh_all_category_tabs()
        self._set_status("URLを更新しました")

    # ----- カテゴリタブ（動的） -----
    def _sync_category_tabs(self):
        """vault_data.categories と Notebook上タブを同期（未分類はタブにしない）"""
        cats = self._unique(self.vault_data.get("categories", [DEFAULT_CATEGORY]) if self.vault_data else [DEFAULT_CATEGORY])
        cats = [c for c in cats if c != DEFAULT_CATEGORY]

        # 既存タブのうち不要なものを削除
        for c in list(self.category_tabs.keys()):
            if c not in cats:
                info = self.category_tabs.pop(c, None)
                if info:
                    try:
                        self.nb.forget(info["frame"])
                    except tk.TclError:
                        pass

        # vault側の順序に沿って不足分を追加
        for c in cats:
            if c not in self.category_tabs:
                self._create_category_tab(c)

        self._refresh_all_category_tabs()

    def _create_category_tab(self, cat: str):
        """カテゴリ名 cat のタブを新規作成してTreeview等を配置"""
        if cat == DEFAULT_CATEGORY:
            return

        frame = ttk.Frame(self.nb)
        # Notebookの末尾に追加（後からD&Dで順序変更可）
        self.nb.add(frame, text=cat)

        # 上段: 検索 + 選択削除
        topbar = ttk.Frame(frame); topbar.pack(fill=tk.X, pady=(8, 8))
        ttk.Label(topbar, text=f"{cat} の一覧").pack(side=tk.LEFT, padx=(10, 10))
        ttk.Label(topbar, text="検索:").pack(side=tk.LEFT)
        search_var = tk.StringVar()
        ttk.Entry(topbar, textvariable=search_var, width=28).pack(side=tk.LEFT)
        ttk.Button(
            topbar, text="検索",
            command=lambda c=cat: self._populate_category_tree(c, self.category_tabs[c]["search_var"].get().strip())
        ).pack(side=tk.LEFT, padx=6)

        # 削除ボタン（カテゴリタブ内の選択エントリ削除）
        del_btn = ttk.Button(topbar, text="レコード削除", command=self._delete_selected, state="disabled")
        del_btn.pack(side=tk.LEFT, padx=(12, 0))

        # 中段: Treeview（URL列あり）
        body = ttk.Frame(frame, padding=(10, 0)); body.pack(fill=tk.BOTH, expand=True)
        cols = ("service", "user", "password", "url", "note")
        tree = ttk.Treeview(body, columns=cols, show="headings", selectmode="browse", height=15)
        tree.heading("service", text="サービス")
        tree.heading("user", text="ユーザID")
        tree.heading("password", text="パスワード")
        tree.heading("url", text="サイトURL")
        tree.heading("note", text="備考")

        tree.column("service", width=260)
        tree.column("user", width=200)
        tree.column("password", width=200)
        tree.column("url", width=240)
        tree.column("note", width=240)

        vsb = ttk.Scrollbar(body, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.LEFT, fill=tk.Y)

        # カテゴリタブ側のダブルクリック挙動
        tree.bind("<Double-1>", lambda e, t=tree: self._on_cat_tree_double_click(e, t))
        tree.bind("<<TreeviewSelect>>", lambda e, c=cat: self._on_cat_tree_select(c))

        # --- DnD バインド（カテゴリタブTreeview） ---
        tree.bind("<ButtonPress-1>",  lambda e, t=tree, c=cat: self._on_tree_button_press(e, t, c))
        tree.bind("<B1-Motion>",       lambda e, t=tree, c=cat: self._on_tree_b1_motion(e, t))
        tree.bind("<ButtonRelease-1>", lambda e, t=tree, c=cat: self._on_tree_button_release(e, t, c))

        self.category_tabs[cat] = {"frame": frame, "tree": tree, "search_var": search_var, "del_btn": del_btn}
        self._populate_category_tree(cat, "")

    def _populate_category_tree(self, cat: str, query: str = ""):
        """カテゴリタブ内のTreeviewを読み込み（order昇順・検索語でフィルタ）"""
        info = self.category_tabs.get(cat)
        if not info or self.fernet is None:
            return
        try:
            self.vault_data = _load_vault(self.fernet)
        except InvalidToken:
            messagebox.showerror("復号エラー", "Vault の復号に失敗しました。"); return

        self._normalize_entries(save_if_changed=True)

        tree = info["tree"]
        for iid in tree.get_children():
            tree.delete(iid)

        entries = list(self.vault_data.get("entries", []))
        entries.sort(key=lambda e: int(e.get("order", 0)))

        q = (query or "").lower()
        filtered = []
        for e in entries:
            if cat not in e.get("labels", []):
                continue
            service = (e.get("service", "") or "").lower()
            user = (e.get("user", "") or "").lower()
            if q == "" or q in service or q in user:
                filtered.append(e)

        for e in filtered:
            url_short = self._shorten(e.get("url", ""))
            note_short = self._shorten(e.get("note", ""))
            tree.insert("", tk.END, iid=e["id"],
                        values=(e.get("service", ""), e.get("user", ""), self._mask_password(e.get("password", "")), url_short, note_short))

        btn = info.get("del_btn")
        if btn:
            btn.config(state="disabled")

        self._set_status(f'[{cat}] Loaded {len(filtered)} items ' + ('(all)' if q == '' else f'(query="{query}")'))

    def _refresh_all_category_tabs(self):
        """全カテゴリタブを現在の検索語のまま再描画"""
        for cat, info in self.category_tabs.items():
            q = info["search_var"].get().strip()
            self._populate_category_tree(cat, q)

    def _on_cat_tree_double_click(self, event, tree: ttk.Treeview):
        """カテゴリタブ：列に応じてID/PW/備考コピー、URLなら起動"""
        col = tree.identify_column(event.x)
        row = tree.identify_row(event.y)
        if not row: return
        tree.selection_set(row)
        if col == "#2":
            self._copy_selected("user")
        elif col == "#3":
            self._copy_selected("password")
        elif col == "#4":  # URL
            entry = self._find_entry_by_id(row)
            if entry:
                self._open_url(entry.get("url", ""))
        elif col == "#5":  # 備考
            self._copy_selected("note")
        else:
            return

    def _on_cat_tree_select(self, cat: str):
        """カテゴリタブ：選択有無で削除ボタンの有効/無効を切り替え"""
        info = self.category_tabs.get(cat)
        if not info: return
        has = bool(info["tree"].selection())
        btn = info.get("del_btn")
        if btn:
            btn.config(state="normal" if has else "disabled")

    # ====== Notebook（カテゴリタブ）D&D ======
    def _nb_index_at(self, x: int, y: int):
        """座標上のタブインデックスを返す。タブ上でなければ None。"""
        try:
            return self.nb.index(f"@{x},{y}")
        except tk.TclError:
            return None

    def _on_nb_tab_press(self, event):
        """タブ見出しのマウス押下→ドラッグ対象の特定（登録/一覧は固定で対象外）"""
        idx = self._nb_index_at(event.x, event.y)
        # 0: 登録, 1: 一覧 → 固定。2以降のみドラッグ開始可
        if idx is None or idx < 2:
            self._tab_dnd = {"tab_id": None, "start": None, "dragging": False}
            return
        tab_id = self.nb.tabs()[idx]
        self._tab_dnd = {"tab_id": tab_id, "start": idx, "dragging": False}

    def _on_nb_tab_motion(self, event):
        """タブ見出しD&D中：目標位置へ挿入（登録/一覧の前には置かない）"""
        td = self._tab_dnd
        if not td.get("tab_id"):
            return
        target = self._nb_index_at(event.x, event.y)
        if target is None:
            return
        if target < 2:
            target = 2  # 「登録」「一覧」の前へは移動不可
        cur = self.nb.index(td["tab_id"])
        if target != cur:
            try:
                self.nb.insert(target, td["tab_id"])
                td["dragging"] = True  # 実際に位置が変わったらドラッグ扱い
            except tk.TclError:
                pass

    def _on_nb_tab_release(self, _event=None):
        """タブ見出しD&D終了時：順序変更があれば categories に永続化"""
        td = self._tab_dnd
        if not td.get("tab_id"):
            return
        if td.get("dragging"):
            self._update_category_order_from_tabs()
            self._set_status("カテゴリタブの順序を更新しました")
        self._tab_dnd = {"tab_id": None, "start": None, "dragging": False}

    def _update_category_order_from_tabs(self):
        """Notebook上のカテゴリタブ順を vault_data['categories'] に反映して保存"""
        if self.vault_data is None or self.fernet is None:
            return
        all_tabs = self.nb.tabs()
        # 2以降がカテゴリタブ
        ui_order = [self.nb.tab(tid, "text") for tid in all_tabs[2:]]
        existing = self.vault_data.get("categories", [DEFAULT_CATEGORY])

        # 既存にあるがUIに出ていないカテゴリがあれば末尾へ（基本発生しないが保険）
        others = [c for c in existing if c != DEFAULT_CATEGORY and c not in ui_order]
        new_cats = [DEFAULT_CATEGORY] + ui_order + others

        self.vault_data["categories"] = new_cats
        _save_vault(self.fernet, self.vault_data)

    # ----- カテゴリ管理 -----
    def _prompt_new_category(self):
        """メニュー等から新規カテゴリ名を入力→追加"""
        name = simpledialog.askstring("カテゴリ追加", "新しいカテゴリ名を入力してください")
        if not name: return
        self._add_category(name.strip())
        self._refresh_categories_ui(select_name=name.strip())
        self._sync_category_tabs()
        self._set_status(f"Category added: {name.strip()}")

    def _add_category(self, name: str):
        """カテゴリ一覧に無ければ追加して保存"""
        if self.fernet is None or not name:
            return
        try:
            data = _load_vault(self.fernet)
        except InvalidToken:
            messagebox.showerror("復号エラー", "Vault の復号に失敗しました。"); return
        cats = data.get("categories", [])
        if name not in cats:
            cats.append(name)
            data["categories"] = self._unique(cats)
            _save_vault(self.fernet, data)
            self.vault_data = data

    def _delete_category_global(self):
        """コンボで選択したカテゴリを全エントリから外し、カテゴリ一覧からも削除"""
        cat = (self.del_cat_var.get() or "").strip()
        if not cat:
            messagebox.showwarning("未選択", "削除するカテゴリを選んでください。"); return
        if cat == DEFAULT_CATEGORY:
            messagebox.showinfo("不可", f'"{DEFAULT_CATEGORY}" は削除できません。'); return
        if not messagebox.askyesno("確認", f'カテゴリ "{cat}" を削除しますか？\n（全エントリから外されます）'):
            return

        try:
            data = _load_vault(self.fernet)
        except InvalidToken:
            messagebox.showerror("復号エラー", "Vault の復号に失敗しました。"); return

        # 各エントリの labels から該当カテゴリを除去。空になったら「未分類」をセット
        for e in data.get("entries", []):
            if "labels" in e and cat in e["labels"]:
                e["labels"] = [lb for lb in e["labels"] if lb != cat] or [DEFAULT_CATEGORY]

        data["categories"] = [c for c in data.get("categories", []) if c != cat]
        _save_vault(self.fernet, data)
        self.vault_data = data

        # UI全面更新
        self._refresh_categories_ui()
        self._sync_category_tabs()
        self._refresh_all_category_tabs()
        self._populate_tree(self.search_var.get().strip())
        self._set_status(f'Category "{cat}" deleted')

    def _delete_categories_from_register(self):
        """登録タブのリストボックスで複数カテゴリを選択削除（未分類は不可）"""
        if self.fernet is None:
            messagebox.showwarning("ロック中", "Vault がロックされています。"); return
        if not hasattr(self, "cat_listbox"):
            return
        sel_idx = self.cat_listbox.curselection()
        if not sel_idx:
            messagebox.showwarning("未選択", "削除するカテゴリを選択してください。"); return
        selected_names = [self.cat_listbox.get(i) for i in sel_idx]
        to_delete = [c for c in selected_names if c != DEFAULT_CATEGORY]
        if not to_delete:
            messagebox.showinfo("不可", f'"{DEFAULT_CATEGORY}" は削除できません。'); return
        names_text = ", ".join(to_delete)
        if not messagebox.askyesno("確認", f"次のカテゴリを削除しますか？\n（全エントリから外されます）\n\n{names_text}"):
            return

        try:
            data = _load_vault(self.fernet)
        except InvalidToken:
            messagebox.showerror("復号エラー", "Vault の復号に失敗しました。"); return

        # 各エントリから該当カテゴリを外す。空になれば「未分類」
        for e in data.get("entries", []):
            labels = e.get("labels", [])
            if labels:
                new_labels = [lb for lb in labels if lb not in to_delete]
                if not new_labels:
                    new_labels = [DEFAULT_CATEGORY]
                if new_labels != labels:
                    e["labels"] = new_labels

        # カテゴリ一覧からも削除
        data["categories"] = [c for c in data.get("categories", []) if c not in to_delete]
        _save_vault(self.fernet, data)
        self.vault_data = data

        # UI更新
        self._refresh_categories_ui()
        self._sync_category_tabs()
        self._refresh_all_category_tabs()
        self._populate_tree(self.search_var.get().strip() if hasattr(self, "search_var") else "")
        self._set_status(f'Categories deleted: {names_text}')

    def _add_selected_to_category(self):
        """一覧の選択行に対してカテゴリを1つ追加（重複は除去）"""
        sel = self.tree.selection()
        if not sel: return
        cat = (self.add_cat_var.get() or "").strip()
        if not cat:
            messagebox.showwarning("未選択", "追加するカテゴリを選んでください。"); return
        iid = sel[0]
        entry = self._find_entry_by_id(iid)
        if not entry: return

        labels = set(entry.get("labels", [])); labels.add(cat)
        entry["labels"] = sorted(labels)

        # vault_dataを更新して保存
        for i, e in enumerate(self.vault_data["entries"]):
            if e.get("id") == iid:
                self.vault_data["entries"][i] = entry; break
        _save_vault(self.fernet, self.vault_data)

        # 一覧の labels 列を書き換え
        vals = list(self.tree.item(iid, "values"))
        vals[5] = ", ".join(entry["labels"])
        self.tree.item(iid, values=vals)
        self.remove_cat_combo["values"] = entry["labels"]
        if self.remove_cat_var.get() not in entry["labels"]:
            self.remove_cat_var.set(entry["labels"][0] if entry["labels"] else "")

        self._refresh_all_category_tabs()
        self._set_status(f'Added "{cat}" to the selected entry')

    def _remove_selected_from_category(self):
        """一覧の選択行から指定カテゴリを外す（空になれば未分類）"""
        sel = self.tree.selection()
        if not sel: return
        iid = sel[0]
        entry = self._find_entry_by_id(iid)
        if not entry: return

        cat = (self.remove_cat_var.get() or "").strip()
        if not cat:
            messagebox.showwarning("未選択", "削除するカテゴリを選んでください。"); return

        labels = [lb for lb in entry.get("labels", []) if lb != cat] or [DEFAULT_CATEGORY]
        entry["labels"] = labels

        for i, e in enumerate(self.vault_data["entries"]):
            if e.get("id") == iid:
                self.vault_data["entries"][i] = entry; break
        _save_vault(self.fernet, self.vault_data)

        # 表示更新
        vals = list(self.tree.item(iid, "values"))
        vals[5] = ", ".join(entry["labels"])
        self.tree.item(iid, values=vals)
        self.remove_cat_combo["values"] = entry["labels"]
        self.remove_cat_var.set(entry["labels"][0] if entry["labels"] else "")

        self._refresh_all_category_tabs()
        self._set_status(f'Removed "{cat}" from the selected entry')

    def _refresh_categories_ui(self, select_name: str | None = None):
        """登録/一覧タブのカテゴリ選択UIを最新のカテゴリ配列で更新"""
        if not self.vault_data: return
        cats = self._unique(self.vault_data.get("categories", [DEFAULT_CATEGORY]))

        # 登録タブ Listbox
        if hasattr(self, "cat_listbox"):
            self.cat_listbox.delete(0, tk.END)
            for c in cats:
                self.cat_listbox.insert(tk.END, c)
            if select_name and select_name in cats:
                idx = cats.index(select_name)
                self.cat_listbox.selection_clear(0, tk.END); self.cat_listbox.selection_set(idx)
            elif DEFAULT_CATEGORY in cats and self.cat_listbox.size() > 0:
                idx = cats.index(DEFAULT_CATEGORY); self.cat_listbox.selection_set(idx)

        # 一覧タブ Combobox（追加用）
        if hasattr(self, "add_cat_combo"):
            self.add_cat_combo["values"] = cats
            if select_name and select_name in cats:
                self.add_cat_combo.set(select_name)
            elif DEFAULT_CATEGORY in cats:
                self.add_cat_combo.set(DEFAULT_CATEGORY)

        # 一覧タブ Combobox（グローバル削除用：未分類除外）
        if hasattr(self, "del_cat_combo"):
            deletables = [c for c in cats if c != DEFAULT_CATEGORY]
            self.del_cat_combo["values"] = deletables
            if select_name and select_name in deletables:
                self.del_cat_combo.set(select_name)
            elif deletables:
                self.del_cat_combo.set(deletables[0])
            else:
                self.del_cat_combo.set("")

    # ----- インポート/エクスポート -----
    def _export_plain(self):
        """現在のvaultを平文JSONとして書き出し（バックアップ/移行用）"""
        if self.fernet is None:
            messagebox.showwarning("ロック中", "まずは解除してください。"); return
        try:
            data = _load_vault(self.fernet)
        except InvalidToken:
            messagebox.showerror("復号エラー", "Vault の復号に失敗しました。"); return

        path = filedialog.asksaveasfilename(
            title="エクスポート先を選択", defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All Files", "*.*")]
        )
        if not path: return
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        self._set_status(f"Exported: {os.path.basename(path)}")

    def _import_plain(self):
        """平文JSONを読み込み、現在のvaultにマージ/置換して保存"""
        if self.fernet is None:
            messagebox.showwarning("ロック中", "まずは解除してください。"); return

        path = filedialog.askopenfilename(
            title="インポートするJSONを選択",
            filetypes=[("JSON", "*.json"), ("All Files", "*.*")]
        )
        if not path:
            return

        # JSONを読み込み
        try:
            with open(path, "r", encoding="utf-8") as f:
                obj = json.load(f)
        except Exception as e:
            messagebox.showerror("読込エラー", f"JSONの読込に失敗しました。\n\n{e}")
            return

        # 許容フォーマット：
        # - ルートが list の場合 → entries として扱う
        # - ルートが dict の場合 → {"entries":[...], "categories":[...]} を想定
        if isinstance(obj, list):
            import_vault = {"entries": obj, "categories": [DEFAULT_CATEGORY]}
        elif isinstance(obj, dict):
            import_vault = {
                "entries": obj.get("entries", []),
                "categories": obj.get("categories", [DEFAULT_CATEGORY]),
            }
        else:
            messagebox.showerror("形式エラー", "サポートされないJSON形式です。")
            return

        # 取り込みデータの正規化（不足項目補完・order整備など）
        try:
            import_vault = self._normalize_vault_obj(import_vault)
        except Exception as e:
            messagebox.showerror("正規化エラー", f"取り込みデータの正規化に失敗しました。\n\n{e}")
            return

        # マージ or 置換 を問い合わせ（Yes=マージ / No=置換 / Cancel=中止）
        ans = messagebox.askyesnocancel(
            "インポート方式の選択",
            "このJSONを現在のVaultに【マージ】しますか？\n\nはい：マージ（追記）\nいいえ：置換（現在のデータを上書き）\nキャンセル：中止"
        )
        if ans is None:
            return

        try:
            current = _load_vault(self.fernet)
        except InvalidToken:
            messagebox.showerror("復号エラー", "Vault の復号に失敗しました。"); return

        if ans:  # マージ
            current = self._normalize_vault_obj(current)

            merged_entries = list(current.get("entries", []))
            existing_ids = set(e.get("id") for e in merged_entries if isinstance(e, dict))
            merged_categories = self._unique(list(current.get("categories", [])) + list(import_vault.get("categories", [])))

            # 追加エントリ：ID衝突時は新IDを採番して末尾に追加
            for e in import_vault.get("entries", []):
                e = dict(e)
                if e.get("id") in existing_ids:
                    e["id"] = secrets.token_hex(16)
                merged_entries.append(e)

            new_vault = {"entries": merged_entries, "categories": merged_categories}
        else:  # 置換
            new_vault = import_vault

        # 最終正規化（order の再インデックスなど）
        new_vault = self._normalize_vault_obj(new_vault)

        # 保存
        try:
            _save_vault(self.fernet, new_vault)
        except Exception as e:
            messagebox.showerror("保存エラー", f"インポート結果の保存に失敗しました。\n\n{e}")
            return

        self.vault_data = new_vault
        # UI更新
        self._refresh_categories_ui()
        self._sync_category_tabs()
        self._refresh_all_category_tabs()
        self._populate_tree(self.search_var.get().strip() if hasattr(self, "search_var") else "")
        messagebox.showinfo(
            "インポート完了",
            f'取り込み完了しました。\n\nエントリ: {len(new_vault.get("entries", []))} 件\nカテゴリ: {len(new_vault.get("categories", []))} 件'
        )
        self._set_status(f'Imported {os.path.basename(path)}')

    # 入力オブジェクトの正規化（order/url/labels/id等の整備）
    def _normalize_vault_obj(self, vault: dict) -> dict:
        """辞書形式のvaultを正規化して返す（不正/不足の補完、order 再採番）"""
        entries_in = vault.get("entries", []) or []
        cats_in = list(vault.get("categories", []) or [])
        cats = self._unique([str(c) for c in cats_in if str(c).strip() != ""]) or [DEFAULT_CATEGORY]
        if DEFAULT_CATEGORY not in cats:
            cats.insert(0, DEFAULT_CATEGORY)

        norm_entries = []
        for raw in entries_in:
            if not isinstance(raw, dict):
                continue
            e = dict(raw)
            # id
            if not isinstance(e.get("id"), str) or len(e["id"]) < 8:
                e["id"] = secrets.token_hex(16)
            # labels
            labels = e.get("labels", [])
            if not isinstance(labels, list) or len(labels) == 0:
                labels = [DEFAULT_CATEGORY]
            else:
                labels = self._unique([str(x) for x in labels if str(x).strip() != ""]) or [DEFAULT_CATEGORY]
            for lb in labels:
                if lb not in cats:
                    cats.append(lb)
            e["labels"] = labels
            # url / note
            e["url"] = e.get("url", "") or ""
            if "note" not in e or not isinstance(e["note"], str):
                e["note"] = ""
            # service/user/password
            e["service"] = e.get("service", "") or ""
            e["user"] = e.get("user", "") or ""
            e["password"] = e.get("password", "") or ""
            # created_at
            try:
                e["created_at"] = int(e.get("created_at", int(time.time())))
            except Exception:
                e["created_at"] = int(time.time())
            # order は後でまとめて整備
            try:
                e["order"] = int(e.get("order")) if "order" in e else None
            except Exception:
                e["order"] = None
            norm_entries.append(e)

        # order 整備ロジック
        have_any_order = any(e["order"] is not None for e in norm_entries)
        if not have_any_order:
            # created_at 昇順で 0..N-1 を付与
            norm_entries.sort(key=lambda x: int(x.get("created_at", 0)))
            for i, e in enumerate(norm_entries):
                e["order"] = i
        else:
            with_order = [e for e in norm_entries if e["order"] is not None]
            without_order = [e for e in norm_entries if e["order"] is None]
            with_order.sort(key=lambda x: int(x["order"]))
            without_order.sort(key=lambda x: int(x.get("created_at", 0)))
            merged = with_order + without_order
            for i, e in enumerate(merged):
                e["order"] = i
            norm_entries = merged

        return {"entries": norm_entries, "categories": self._unique(cats)}

    # ----- 削除/コピー等 -----
    def _get_selected_tree(self) -> ttk.Treeview | None:
        """現在選択状態の Treeview を返す（一覧 or 各カテゴリタブ）"""
        # 1) 一覧タブ
        if hasattr(self, "tree") and self.tree.selection():
            return self.tree
        # 2) 各カテゴリタブ
        for info in self.category_tabs.values():
            tv = info.get("tree")
            if tv is not None and tv.selection():
                return tv
        return None

    def _delete_selected(self):
        """選択されている Treeview の選択行を削除（一覧/各カテゴリタブ）"""
        tv = self._get_selected_tree()
        if tv is None:
            messagebox.showwarning("未選択", "削除する行を選択してください。")
            return

        sel = tv.selection()
        if not sel:
            messagebox.showwarning("未選択", "削除する行を選択してください。")
            return

        iid = sel[0]
        self._confirm_and_delete(iid)

        # 再描画（検索語は維持）
        if hasattr(self, "search_var"):
            self._populate_tree(self.search_var.get().strip())
        self._refresh_all_category_tabs()

    def _confirm_and_delete(self, iid: str):
        """削除確認ダイアログ→OKなら実データから除去し、order再採番＆表示削除"""
        entry = self._find_entry_by_id(iid)
        if not entry: return
        svc = entry.get("service", "") or "(サービス未入力)"
        usr = entry.get("user", "") or "(ID未入力)"
        labels = ", ".join(entry.get("labels", [])) or DEFAULT_CATEGORY
        if not messagebox.askyesno("確認", f"次のエントリを削除しますか？\n\nサービス: {svc}\nユーザID: {usr}\n所属タブ: {labels}"):
            return

        # 実データから除去
        entries = self.vault_data.get("entries", [])
        new_entries = [e for e in entries if e.get("id") != iid]
        if len(new_entries) == len(entries): return
        self.vault_data["entries"] = new_entries

        # order を再インデックス化
        self.vault_data["entries"].sort(key=lambda x: int(x.get("order", 0)))
        for i, e in enumerate(self.vault_data["entries"]):
            e["order"] = i

        _save_vault(self.fernet, self.vault_data)

        # 各 Treeview から行を消す（存在すれば）
        try: self.tree.delete(iid)
        except tk.TclError: pass
        for info in self.category_tabs.values():
            tv = info.get("tree")
            try:
                if tv is not None:
                    tv.delete(iid)
            except tk.TclError:
                pass

        self._refresh_all_category_tabs()
        self._set_status("Deleted")

    def _copy_selected(self, field: str):
        """選択行の特定フィールド（user/password/noteなど）をクリップボードへコピー"""
        tv = self._get_selected_tree()
        iid = tv.selection()[0] if tv and tv.selection() else None
        if not iid:
            return
        entry = self._find_entry_by_id(iid)
        if not entry: return
        val = entry.get(field)
        if val is None: return
        self._copy_to_clipboard(val)
        label = {"user": "ID", "password": "PW", "note": "備考"}.get(field, field.upper())
        self._set_status(f"{label} をコピーしました")

    def _find_entry_by_id(self, entry_id: str):
        """entries から id 一致のエントリを返す"""
        for e in self.vault_data.get("entries", []):
            if e.get("id") == entry_id:
                return e
        return None

    def _normalize_entries(self, save_if_changed: bool = False):
        """現在ロード済みの self.vault_data に対して整合性を確保（カテゴリ/labels/url/note/order等）"""
        changed = False
        if "categories" not in self.vault_data or not isinstance(self.vault_data["categories"], list):
            self.vault_data["categories"] = [DEFAULT_CATEGORY]; changed = True
        else:
            self.vault_data["categories"] = self._unique(self.vault_data["categories"])
            if DEFAULT_CATEGORY not in self.vault_data["categories"]:
                self.vault_data["categories"].insert(0, DEFAULT_CATEGORY); changed = True

        entries = self.vault_data.get("entries", [])
        for e in entries:
            # id が弱い/無い場合は採番
            if not isinstance(e.get("id"), str) or len(e["id"]) < 8:
                e["id"] = secrets.token_hex(16); changed = True
            # labels の正規化（空なら未分類）
            if "labels" not in e or not isinstance(e["labels"], list) or len(e["labels"]) == 0:
                e["labels"] = [DEFAULT_CATEGORY]; changed = True
            else:
                labels = self._unique([str(x) for x in e["labels"] if str(x).strip() != ""])
                if not labels:
                    labels = [DEFAULT_CATEGORY]
                for lb in labels:
                    if lb not in self.vault_data["categories"]:
                        self.vault_data["categories"].append(lb); changed = True
                e["labels"] = labels
            # url / note の互換フィールド補完
            if "url" not in e or not isinstance(e["url"], str):
                e["url"] = ""; changed = True
            if "note" not in e or not isinstance(e["note"], str):
                e["note"] = ""; changed = True
            # order は後段でまとめて整備

        # order 一括整備
        if entries:
            have_any_order = any("order" in e and isinstance(e.get("order"), (int, float, str)) for e in entries)
            if not have_any_order:
                # created_at 昇順で 0..N-1 を付与
                entries.sort(key=lambda x: int(x.get("created_at", 0)))
                for i, e in enumerate(entries):
                    e["order"] = i
                changed = True
            else:
                # order 指定済みを優先、無いものは created_at 昇順の後ろに連結
                with_order, without_order = [], []
                for e in entries:
                    try:
                        e["_tmp_order"] = int(e.get("order"))
                        with_order.append(e)
                    except Exception:
                        without_order.append(e)
                with_order.sort(key=lambda x: x["_tmp_order"])
                without_order.sort(key=lambda x: int(x.get("created_at", 0)))
                merged = with_order + without_order
                for i, e in enumerate(merged):
                    if int(e.get("order", -1)) != i:
                        e["order"] = i
                        changed = True
                    if "_tmp_order" in e:
                        del e["_tmp_order"]
                self.vault_data["entries"] = merged

        if changed and save_if_changed:
            _save_vault(self.fernet, self.vault_data)

    def _copy_to_clipboard(self, text: str):
        """テキストをクリップボードへ入れ、15秒後に自動クリア（漏洩対策）"""
        ticket = secrets.token_hex(8)
        self._clipboard_ticket = ticket
        try:
            self.clipboard_clear(); self.clipboard_append(text)
        except tk.TclError:
            return
        self.after(15_000, lambda: self._auto_clear_clipboard(ticket))

    def _auto_clear_clipboard(self, ticket: str):
        """発行済みチケットと一致する場合のみクリップボードを消去"""
        if self._clipboard_ticket == ticket:
            try: self.clipboard_clear()
            except tk.TclError: pass
            if self._clipboard_ticket == ticket:
                self._clipboard_ticket = None
                self._set_status("Clipboard cleared")

    @staticmethod
    def _mask_password(pw: str) -> str:
        """パスワードの長さを一定範囲に正規化して黒丸でマスク表示"""
        n = min(max(len(pw), 8), 24)
        return "•" * n

    # ----- misc -----
    @staticmethod
    def _unique(seq):
        """順序を保ったユニーク化"""
        seen = set(); out = []
        for x in seq:
            if x not in seen:
                seen.add(x); out.append(x)
        return out

    def _center_on_screen(self):
        """起動時に画面中央付近へウィンドウを配置"""
        self.update_idletasks()
        w = self.winfo_width(); h = self.winfo_height()
        sw = self.winfo_screenwidth(); sh = self.winfo_screenheight()
        x = int((sw - w) / 2); y = int((sh - h) / 2 * 0.9)
        self.geometry(f"+{x}+{y}")

    def _on_close(self):
        """アプリ終了"""
        self.destroy()

    def _set_status(self, text: str):
        """ステータスバーのテキスト更新"""
        self._status_var.set(text)

    @staticmethod
    def _python_version():
        """使用中のPythonバージョン文字列"""
        return sys.version.split()[0]


if __name__ == "__main__":
    # Tkアプリ開始
    VaultApp().mainloop()
