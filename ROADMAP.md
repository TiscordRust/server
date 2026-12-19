# Tiscord | نقشه‌راه توسعه برای ایجنت

این سند فهرست پیشنهادهاست. ترتیب اجرا پیشنهادی است و وضعیت هر قابلیت باید روی شاخهٔ جاری بررسی شود. تیک خالی یعنی نتیجه هنوز در این سند تأیید نشده است.

## روش اجرا

نمونهٔ درخواست برای ایجنت

> فقط Q01 را بررسی و در صورت نیاز پیاده‌سازی کن. دستورهای اجراشده و نتیجه را گزارش کن. اگر بخشی قابل آزمون نیست، تیک را باز بگذار و روش آزمون باقی‌مانده را بنویس.

1. شناسهٔ خواسته‌شده را پیدا کن. اگر فقط اولویت خواسته شده، از اولین مورد باز در همان اولویت شروع کن. شناسه‌های داخل پرانتز به کارهای مرتبط اشاره می‌کنند.
2. ابتدا `git status --short`، کد، تست‌ها و تنظیمات مرتبط را بخوان. تغییرات جاری دیگران را حفظ کن. اگر معیار از قبل برقرار است، فقط شواهد را ثبت کن.
3. برای باگ، رفتار فعلی را بازتولید کن. برای قابلیت جدید، مسیر موفق و یک حالت خطا را مشخص کن. در ردیف‌های چندبخشی هر بار یک بخش مستقل را تحویل بده و بخش‌های باقی‌مانده را ثبت کن.
4. تغییر را به همان کار محدود کن. برای ردیف «طرح»، خروجی یک سند تصمیم‌گیری در `docs/` است. اجرای طرح، انتشار عمومی و عملیات روی دادهٔ واقعی خارج از دامنهٔ این فهرست‌اند.
5. آزمون مرتبط و `git diff --check` را اجرا کن. فقط پس از احراز تمام معیارهای ردیف، آن را به `[x]` تغییر بده و زیرش شاهد کوتاه اضافه کن. اجرای ناقص یا محیط در دسترس نبودن را گزارش کن.

**قالب تحویل** — شناسه، رفتار قبل و بعد، فایل‌های تغییرکرده، فرمان و نتیجهٔ آزمون، محدودیت‌ها و کار باقی‌مانده.

## مسیرها و آزمون‌ها

فرمان‌ها از ریشهٔ مخزن اجرا می‌شوند. فقط بررسی‌های مرتبط با تغییر را انتخاب کن. آزمون رفتاری هر ردیف مکمل این فرمان‌هاست.

| حوزه | نقطهٔ شروع | بررسی |
|---|---|---|
| وب | [کامپوننت‌ها](apps/ui/src/components/) و [کتابخانه‌ها](apps/ui/src/lib/) | `npm --prefix apps/ui run typecheck` و `npm --prefix apps/ui run build` |
| صدا و پروتکل | [اسکریپت‌های UI](apps/ui/package.json) | `npm --prefix apps/ui run test:voice` و `npm --prefix apps/ui run test:protocol` |
| سرور | [مسیریابی](crates/server/src/main.rs) و [خطاها](crates/server/src/error.rs) | `cargo test --locked -p tiscord-server` |
| دسکتاپ | [چرخهٔ برنامه](apps/desktop/src-tauri/src/lib.rs) و [پیکربندی](apps/desktop/src-tauri/tauri.conf.json) | `cargo check --locked --manifest-path apps/desktop/Cargo.toml -p tiscord-desktop` و آزمون روی سیستم‌عامل هدف |
| انتشار | [CI](.github/workflows/ci.yml) و [Release](.github/workflows/release.yml) | مراحل تغییرکرده را محلی یا در اجرای آزمایشی بدون انتشار بررسی کن |
| معماری | [امنیت](SECURITY.md) و [توپولوژی نودها](https://github.com/TiscordRust/docs/blob/main/NODE_ARCHITECTURE.md) | اثر تغییر بر کلاینت قدیمی، دادهٔ موجود و حالت چندنودی را ثبت کن |

## P0 — پایداری و کنترل دسترسی

- [x] **Q01 — تست پروتکل در CI** · فرمان `test:protocol` را در job رابط کاربری پس از نصب وابستگی‌ها اجرا کن. شکست تست باید job را متوقف کند.
  - شاهد: در `.github/workflows/ci.yml` (job `ui`) نصب Rust (`dtolnay/rust-toolchain@stable` و `Swatinem/rust-cache@v2`)، ساخت `cargo build --locked -p tiscord-server` و اجرای `npm run test:protocol` (متصل با `&&` پس از `npm ci`، `build` و `test:voice`) اضافه شد. اجرای محلی `cargo build --locked -p tiscord-server`، `npm --prefix apps/ui run test:protocol` (5/5 pass)، `npm --prefix apps/ui run test:voice` (24/24 pass) و `git diff --check` موفق بود.
- [x] **Q02 — بررسی Rust در CI** · قالب‌بندی هر دو workspace را با `cargo fmt --all -- --check` و برای دسکتاپ با مسیر manifest خودش بررسی کن. Clippy باید هر دو بستهٔ `tiscord-remote` و `tiscord-desktop` را پوشش دهد.
  - شاهد: هر دو workspace با `cargo fmt` فرمت شدند و `cargo fmt --all -- --check`، `cargo fmt --manifest-path apps/desktop/Cargo.toml -- --check` و `cargo clippy --manifest-path apps/desktop/Cargo.toml --locked -p tiscord-remote -p tiscord-desktop --all-targets -- -D warnings` همگی با کد `0` و بدون هشدار پاس شدند. `.github/workflows/server-ci.yml` و `.github/workflows/ci.yml` به‌روزرسانی شدند.
- [x] **D01 — بازگشت از Dock در macOS** · مسیر `CloseRequested` و `RunEvent::Reopen` را بررسی کن. حین تماس پنجره را ببند و از Dock باز کن. همان پنجره باید فوکوس بگیرد و تماس ادامه یابد. خروج صریح همچنان برنامه را ببندد.
  - شاهد: در `apps/desktop/src-tauri/src/lib.rs` مسیر `RunEvent::Reopen`، `CloseRequested` و `RunEvent::Exit` روی macOS ARM64 (`MacBook Pro M1`) با `cargo test` (`11/11`)، `cargo clippy -- -D warnings`، بیلد `Tiscord.app` / `Tiscord_0.3.8_aarch64.dmg` و آزمون تعاملی زنده با `tauri dev` (مخفی شدن پنجره حین تماس، بازگشت از Dock با حفظ تماس و خروج کامل با `Cmd+Q`) تأیید شد.
- [x] **U01 — بازیابی از خطای React** · برای رندر ناموفق Error Boundary و تلاش مجدد اضافه کن. با خطای عمدی در نمای چت، پیام قابل فهم دیده شود و پس از رفع خطا نما بازیابی شود.
  - شاهد: کامپوننت `apps/ui/src/components/ErrorBoundary.tsx` ساخته شد و در `apps/ui/src/main.tsx` (ریشهٔ برنامه) و `apps/ui/src/components/Shell.tsx` (اطراف `ChatView`، `DmView` و `GroupDmView` با `resetKey` کانال/مکالمه) نصب شد. `npm --prefix apps/ui run typecheck`، `npm --prefix apps/ui run build` و `node --test apps/ui/tests/error-boundary.test.mjs` (2/2 pass) موفق بودند.
- [x] **S01 — خاموشی کنترل‌شده** · با SIGTERM پذیرش اتصال جدید متوقف شود، WebSocketها بسته شوند و دادهٔ معلق `AckerBuffer` پیش از خروج تخلیه شود. زمان انتظار محدود و خطای تخلیه قابل مشاهده باشد.
  - شاهد: `Hub::close_all` در `crates/server/src/hub.rs`، ارسال `CloseFrame(1001)` در `crates/server/src/api.rs` و `shutdown_signal` (SIGINT/SIGTERM) + `serve_with_graceful_shutdown` + `flush_acker_bounded` با timeout محدود در `crates/server/src/main.rs` پیاده‌سازی شد. `cargo test --locked -p tiscord-server graceful_shutdown_closes_sockets_flushes_acker_and_reports_errors` موفق بود.
- [x] **S02 — سلامت سرویس** · `/healthz` و `/readyz` را به همراه [Compose](deploy/docker-compose.yml) بررسی کن. هنگام قطع وابستگی ضروری، فرایند زنده بماند و readiness پاسخ 503 بدهد. پس از بازیابی دوباره آماده شود.
  - شاهد: مسیرهای `GET /healthz` و `GET /readyz` (بررسی SQLite و پوشهٔ ذخیره‌سازی با timeout محدود) در `crates/server/src/main.rs` و `healthcheck` روی `/readyz` در `deploy/docker-compose.yml` اضافه شد. `cargo test --locked -p tiscord-server healthz_and_readyz_reflect_dependency_outage_and_recovery` (قطع و بازیابی وابستگی و پاسخ 503/200) موفق بود.
- [x] **A01 — نشست و خروج** · دستگاه‌های فعال و لغو یک نشست را به خروج سمت سرور وصل کن. پس از `POST /api/auth/logout` توکن همان نشست در HTTP و اتصال مجدد WS رد شود و نشست دوم معتبر بماند. تکلیف JWTهای قبلی روشن باشد.
  - شاهد: جدول `user_sessions` (`0034_user_sessions.sql`)، claim `sid` در `crates/server/src/auth.rs`، مسیرهای `POST /api/auth/logout`، `GET /api/auth/sessions` و `DELETE /api/auth/sessions/{sid}` در `crates/server/src/api.rs` و اتصال UI در `App.tsx` و `SettingsModal.tsx` پیاده‌سازی شد. JWTهای قدیمی بدون `sid` با `session_version` معتبر می‌مانند، در `/api/auth/refresh` به نشست‌دار ارتقا می‌یابند و با `logout` از طریق افزایش `session_version` باطل می‌شوند. `cargo test --locked -p tiscord-server session_logout_and_revocation_isolate_sessions_and_handle_legacy_jwts` موفق بود.
- [x] **A02 — سیاست مبدأ** · برای CORS فهرست مبدأهای مجاز قابل تنظیم تعریف کن. درخواست عادی و preflight را برای وب، دسکتاپ و مبدأ غیرمجاز آزمایش کن. مبدأ غیرمجاز نباید مجوز خواندن پاسخ بگیرد.
  - شاهد: `TISCORD_CORS_ORIGINS` (`Config::cors_origins` با پیش‌فرض `key_origins` + مبدأهای Tauri دسکتاپ) در `crates/server/src/config.rs` و `cors_layer` جایگزین `CorsLayer::permissive()` در `crates/server/src/main.rs` شد. `cargo test --locked -p tiscord-server cors_policy_allows_web_and_desktop_and_blocks_unknown_origins` (GET و OPTIONS برای وب، دسکتاپ و مبدأ غیرمجاز) موفق بود.
- [x] **A03 — سیاست‌های وب و Tauri** · CSP، Permissions-Policy و nosniff را برای پاسخ‌های مرتبط بررسی کن. دسترسی global Tauri و `connect-src` را به نیاز واقعی محدود کن. ورود، اتصال به نود سفارشی، رسانه و تماس باید کار کنند و منبع غیرمجاز مسدود شود.
  - شاهد: middleware `security_headers` (`X-Content-Type-Options: nosniff`، `Referrer-Policy`، `Permissions-Policy` و `Content-Security-Policy` بدون `connect-src *`) در `crates/server/src/main.rs` اضافه و CSP در `apps/desktop/src-tauri/tauri.conf.json` محدود شد (`capabilities/default.json` دسترسی Tauri را به `core:default`، `autostart` و `notification` محدود نگه می‌دارد؛ `withGlobalTauri` به دلیل پل `session.ts` بدون `@tauri-apps/api` حفظ شد). `cargo test --locked -p tiscord-server security_headers_include_csp_permissions_policy_and_nosniff` و `test:protocol` (5/5) موفق بودند.
- [x] **A04 — دستگاه‌های رمزنگاری** · در [پنل امنیت](apps/ui/src/components/E2eeSecurityModal.tsx) فهرست و حذف تأییدشده را به `DELETE /api/e2ee/devices/{did}` متصل کن. پس از بارگذاری مجدد حذف پایدار باشد و حذف دستگاه کاربر دیگر رد شود.
  - شاهد: بخش «My Registered E2EE Devices» با دریافت از `GET /api/e2ee/devices` و تأیید دومرحله‌ای حذف متصل به `DELETE /api/e2ee/devices/{did}` در `apps/ui/src/components/E2eeSecurityModal.tsx` پیاده‌سازی شد. `npm --prefix apps/ui run typecheck`، `npm --prefix apps/ui run build` و `cargo test --locked -p tiscord-server e2ee_device_revocation_persists_and_blocks_other_users` (پایداری پس از reload و رد حذف دستگاه کاربر دیگر با `404`) موفق بودند.

## P1 — تجربهٔ روزمره و نگهداری

### دسکتاپ

- [ ] **D02 — دعوت با لینک عمیق** · ثبت `tiscord://join?code=...` را با [پردازش لینک](apps/ui/src/lib/links.ts) هماهنگ کن. در اجرای سرد و باز بودن برنامه یک پیش‌نمایش دعوت ظاهر شود. کد نامعتبر یا لینک تکراری عضویت ایجاد نکند.
  - وضعیت: استخراج و صف اجرای سرد/گرم `tiscord://` (`PendingDeepLink` + `frontend_ready` بدون باقی‌ماندن لینک تکراری، `take_pending_deep_link` و رویداد `deep-link`) در `apps/desktop/src-tauri/src/lib.rs` و `parseDeepLinkInvite` + deduplication و باز کردن پیش‌نمایش `GuildDialog` در `apps/ui/src/lib/links.ts` و `Shell.tsx` پیاده‌سازی و تست شدند. باقی‌مانده برای بستن تیک: ثبت سیستم‌عاملی طرح URI `tiscord://` در مانیفست‌های نصب (Windows NSIS/Registry، macOS `CFBundleURLTypes` + `RunEvent::Opened`، Linux `.desktop` `x-scheme-handler/tiscord`) و آزمون سرد/گرم روی سیستم‌عامل هدف.
- [x] **D03 — وضعیت پنجره** · اندازه، موقعیت، نمایشگر و حالت maximized پس از اجرا بازیابی شوند. با جدا شدن نمایشگر پنجره در محدودهٔ دید باز شود.
  - شاهد: ماژول `apps/desktop/src-tauri/src/window_state.rs` (ذخیرهٔ `inner_size` با نوشتن اتمی و debounce درون‌حافظه‌ای، بازیابی `set_position` پیش از `set_size` برای نمایشگرهای mixed-DPI، اولویت نمایشگر اصلی و clamp نوار عنوان روی لبهٔ بالا در `clamp_to_monitors`) ساخته و به `setup`، `on_window_event` و `RunEvent::Exit` متصل شد. تست‌های `window_state::tests::*` (4/4 pass) و `cargo clippy -- -D warnings` موفق بودند.
- [x] **D04 — اعلان و خوانده‌نشده** · کلیک اعلان [sound.ts](apps/ui/src/lib/sound.ts) همان کانال یا DM را فوکوس کند. شمارندهٔ عنوان و badge با خواندن پاک شوند. جلب توجه پنجره به DND احترام بگذارد.
  - شاهد: فرمان‌های `window_focus_main`، `window_request_attention` و `window_set_badge_count` (بدون تداخل با tooltip در `tray_sync_state`) در `lib.rs` و `syncUnreadTitleAndBadge` + احترام به `dndActive` در `apps/ui/src/lib/sound.ts` و `Shell.tsx` متصل شدند. `npm --prefix apps/ui run test:voice` (44/44) و `cargo test -p tiscord-desktop` موفق بودند.
- [x] **D05 — عیب‌یابی محلی** · لاگ چرخشی محدود، ثبت panic و خروجی Settings → Help اضافه کن. در گزارش آزمایشی خطا قابل ردیابی باشد و توکن، کلید و متن پیام دیده نشوند.
  - شاهد: ماژول `apps/desktop/src-tauri/src/diagnostics.rs` (لاگ چرخشی ۲۵۶ کیلوبایتی، `install_panic_hook` با `try_lock` بدون ریسک deadlock و `redact_sensitive` مقاوم برای JSON با فاصله، پارامترهای URL، `Authorization: Basic/Bearer/Bot`، JWT/تک‌توکن‌های داخل نقل‌قول، کلید PEM و متن پیام) + `diagnostics_export` و تب «Help & Diagnostics» در `SettingsModal.tsx` پیاده‌سازی شد. تست‌های `diagnostics::tests::*` (3/3 pass) موفق بودند.
- [x] **D06 — مرورگر سیستم** · لینک‌های Help، چت و Markdown از یک مسیر اعتبارسنجی عبور کنند. HTTP و HTTPS در مرورگر سیستم باز شوند و طرح‌های فایل و اسکریپت رد شوند. دعوت داخلی به D02 برسد.
  - شاهد: `validate_external_url` و `open_uri_os` (استفاده مستقیم از Win32 `ShellExecuteW` روی ویندوز بدون `cmd.exe`، `open --` روی مک و `xdg-open` با reap روی لینوکس) در `lib.rs` و `validateExternalUrl` / `openValidatedLink` در `apps/ui/src/lib/links.ts` متصل به `Shell.tsx` (شامل کلیک با modifier روی دسکتاپ)، `ChatView.tsx`، `SettingsModal.tsx` و `ContextMenu.tsx` (import ایستا). تست‌های Rust و `links-and-desktop.test.mjs` موفق بودند.
- [ ] **D07 — کلیدهای سراسری** · [تنظیمات کلیدها](apps/ui/src/lib/keybinds.ts) و [PTT](apps/desktop/src-tauri/src/ptt.rs) را بررسی کن. Mute، Deafen، Camera و Leave در پس‌زمینه یک بار اجرا شوند. روی X11 و Wayland تداخل، عبور کلید و رها شدن PTT را آزمایش کن. محدودیت سیستم به کاربر نمایش داده شود.
  - وضعیت: همگام‌سازی `global_hotkeys_sync` به استارتاپ `Shell.tsx` منتقل شد تا بدون باز کردن Settings هم کار کند و از دوباراجرا شدن با `keydown` جلوگیری شود؛ پوشش کلیدهای `parse_global_shortcut` و تشخیص Wayland (`WAYLAND_DISPLAY` + `XDG_SESSION_TYPE`) نیز کامل شد. باقی‌مانده برای بستن تیک: آزمون تعاملی عبور کلید و رها شدن PTT روی دسکتاپ گرافیکی Linux X11/Wayland.
- [x] **D08 — وضعیت Idle** · در macOS و Linux زمان بی‌فعالیتی را به AFK و حضور خودکار وصل کن. با بازگشت کاربر وضعیت بازیابی شود و انتخاب دستی DND یا Invisible حفظ شود.
  - شاهد: `system_idle_ms` روی Windows/macOS/Linux و تایمر حضور خودکار در `Shell.tsx` با `autoIdledRef`/`presenceRef` (رفع باگ عدم بازگشت به `online` هنگام تغییر وضعیت و حفظ `dnd`/`invisible`) + تست‌های `tiscord-desktop` و `test:voice` (44/44) تأیید شدند.
- [x] **D09 — منوی Tray** · آیکون تماس، بی‌صدا، ناشنوا و خوانده‌نشده و فعال بودن گزینه‌ها با UI همگام باشند. تغییر Online، Idle، DND و Invisible در هر دو جهت دیده شود.
  - شاهد: `TrayHandles` (شروع `mute`/`deafen` در حالت غیرفعال تا آغاز تماس) و `tray_sync_state` در `lib.rs` و اشتراک هم‌زمان `useVoice()` و `useCall()` در `Shell.tsx` + `tray-set-presence` دوطرفه پیاده‌سازی و تأیید شدند.
- [x] **D10 — دسترسی‌ها** · وضعیت میکروفون، دوربین، ضبط صفحه و Accessibility را با میان‌بر تنظیمات سیستم نمایش بده. رد مجوز و تغییر آن از تنظیمات در UI منعکس شود.
  - شاهد: `open_system_permission_settings` (اعتبارسنجی `kind` در تمام پلتفرم‌ها و باز کردن مستقیم از طریق `open_uri_os`) در `lib.rs` و `SystemPermissionsPanel` با `navigator.permissions.query` + پاک‌سازی ایمن listener پس از unmount در `SettingsModal.tsx` تأیید شدند.
- [x] **D11 — ویرایش و کنترل بومی** · [منوی زمینه](apps/ui/src/components/ContextMenu.tsx) غلط‌یاب input و textarea را حفظ کند. زوم با Ctrl/Cmd و کلیدهای +، − و 0، منوهای App/Edit/View/Window مک و MediaSession جداگانه تست شوند.
  - شاهد: حفظ منوی غلط‌یاب بومی برای ورودی‌های متنی و `contentEditable` در `ContextMenu.tsx`، زوم بومی دسکتاپ `0.7–2.0` (`window_set_zoom` بدون دخالت در زوم مرورگر وب)، منوهای بومی مک و `navigator.mediaSession` برای ویس و تماس ۱به۱ (با پاک‌سازی handlerها پس از پایان تماس) تأیید شدند.

### حساب، سرور و API

- [ ] **A05 — ورود دومرحله‌ای کاربران** · ثبت، تأیید، بازیابی و غیرفعال‌سازی TOTP را برای حساب عادی تست کن. کد نامعتبر یا مصرف‌شده پذیرفته نشود و ورود ادمین مستقل بماند.
  - وضعیت: سمت سرور (`0036_user_totp.sql` و `crates/server/src/user_totp.rs` با reuse از `crate::totp`، مسدودسازی `409` در setup مجدد، کدهای بازیابی ۸۰بیتی با salt اختصاصی و CAS اتمیک، rate-limit و تست `user_totp_2fa_enrollment_login_replay_recovery_and_disable`) کامل و سخت‌سازی شده است. باقی‌مانده برای بستن تیک: اتصال رابط کاربری ورود (دریافت کد TOTP/بازیابی در `AuthScreens.tsx`) و پنل فعال/غیرفعال‌سازی 2FA در `SettingsModal.tsx`.
- [ ] **A06 — Passkey** · ثبت، ورود و لغو WebAuthn را تست کن. چالش منقضی یا تکراری رد شود و مسیر بازیابی حساب مستند باشد.
  - وضعیت: اسکلت سمت سرور (`0038_passkeys_and_p2_extensions.sql` و `crates/server/src/passkey.rs` با بافر چالش محدود، rate-limit و اعمال 2FA) بر پایهٔ امضای سفارشی Ed25519 پیاده‌سازی و تست شده است. باقی‌مانده برای بستن تیک: پیاده‌سازی واقعی WebAuthn/FIDO2 (تأیید `clientDataJSON`، `authenticatorData`، `origin`/`rpIdHash` و CBOR/COSE) و اتصال `navigator.credentials` در UI.
- [ ] **A07 — دادهٔ حساب** · خروجی قابل دریافت و حذف حساب با تأیید مجدد را روی حساب آزمایشی بررسی کن. خروجی به همان کاربر محدود باشد، نشست‌ها پس از حذف باطل شوند و موارد باقی‌مانده مستند شوند.
  - وضعیت: سمت سرور (`GET /api/v1/me/export` و `DELETE /api/v1/me` با الزام رمز عبور + 2FA، `409 Conflict` هنگام مالکیت سرور، پاک‌سازی کلیدهای خارجی بدون خطای ۵۰۰، ابطال نشست‌ها و بستن WS) پیاده‌سازی و در `account_export_is_scoped_and_deletion_invalidates_all_sessions` تست شده است. باقی‌مانده برای بستن تیک: دکمه‌های دریافت خروجی داده و حذف تأییدشدهٔ حساب در `SettingsModal.tsx`.
- [x] **S03 — ردیابی درخواست** · لاگ JSON با Request ID سراسری تولید کن. یک درخواست ناموفق از پاسخ تا لاگ دنبال شود و اطلاعات ورود ثبت نشود.
  - شاهد: middleware `observability::middleware` در `crates/server/src/observability.rs` سرآیند `X-Request-Id` را در پاسخ بازمی‌گرداند (و در CORS expose شده) و لاگ JSON بدون اطلاعات ورود و query ثبت می‌کند. `observability_request_id_prometheus_metrics_openapi_and_otel_resilience` موفق بود.
- [x] **S04 — پایش** · متریک‌های Prometheus در `/metrics` و trace اختیاری OpenTelemetry اضافه کن. درخواست نمونه در هر دو قابل تشخیص باشد و قطع collector سرویس را مختل نکند.
  - شاهد: `GET /metrics` (محدود به loopback یا `TISCORD_METRICS_TOKEN` و خارج از CORS، با escape برچسب‌ها، استفاده از `MatchedPath` برای جلوگیری از انفجار cardinality در ۴۰۴ و RAII `InFlightGuard`) و worker محدود OTel (`mpsc::channel(256)`) در `crates/server/src/observability.rs` پیاده‌سازی و آزمون شدند.
- [ ] **S05 — قرارداد API** · مسیرهای `/api/v1/`، OpenAPI، Swagger و کد خطای ماشین‌خوان را از یک مسیر نمونه شروع کن. پاسخ موفق و ناموفق با مستندات تطبیق داشته باشند. پوشش کل مسیرها و سازگاری کلاینت قبلی را پیش از بستن ثبت کن.
  - وضعیت: برابری `/api/v1/*` و `/api/*`، فهرست مسیرها در `GET /api/v1/openapi.json` و فیلد ماشین‌خوان `code` در `ApiError` پیاده‌سازی و تست شدند. باقی‌مانده برای بستن تیک: تعریف schemaهای واقعی `parameters`، `requestBody` و `responses` برای مسیرها در `openapi.rs` و صفحهٔ تعاملی Swagger UI (در حال حاضر `/api/v1/docs` یک فهرست HTML ایستا است).
- [x] **S06 — ادامهٔ WebSocket** · با `session_id` و `seq` رویدادهای وقفه را به ترتیب بازیابی کن. قطعی کوتاه پیام تکراری نسازد. با انقضای بافر همگام‌سازی کامل انجام شود و مجوزهای لغوشده رعایت شوند.
  - شاهد: بافر `UserReplay` (با TTL، حذف هنگام `close_user`، ثبت `seq` در هر فریم `Event` و حذف تکرار فریم‌های در پرواز با `replayed_watermark`) و `filter_resumed_events` (fail-closed روی کانال حذف‌شده و بررسی مجدد عضویت گروه و ترد خصوصی) در `hub.rs` و `api.rs` پیاده‌سازی و در `ws_resume_replays_in_order_handles_expiry_and_enforces_revoked_permissions` تست شدند.
- [x] **S07 — صفحه‌بندی** · برای members، audit-logs، threads، pins، bans و invites قرارداد cursor یکسان تعریف کن. پیمایش چند صفحه با کلیدهای مرتب‌سازی برابر هیچ رکوردی را حذف یا تکرار نکند.
  - شاهد: قرارداد `CursorQuery` (`pagination.rs`) روی هر شش مسیر شامل فعال شدن صفحه‌بندی با `limit` تنها در `list_audit_logs` اعمال و در `pagination::tests::equal_sort_keys_traverse_without_gaps_or_duplicates` تأیید شد.
- [x] **S08 — جستجوی FTS5** · دادهٔ قبلی را ایندکس کن. ایجاد، ویرایش و حذف در نتایج فارسی و انگلیسی منعکس شود. پیام غیرمجاز یا محتوای رمزگذاری‌شدهٔ خصوصی وارد نتایج سرور نشود.
  - شاهد: مایگریشن `0035_messages_fts5.sql` و کوئری FTS5 اصلاح‌شده در `api.rs` (حذف شرط متناقض `LIKE` و محدودسازی توکن‌ها برای پشتیبانی کامل جستجوی چندکلمه‌ای فارسی/انگلیسی). تست `fts5_search_indexes_persian_english_edits_deletes_and_excludes_encrypted` موفق بود.

### رابط کاربری و تماس

- [x] **U02 — صفحه‌کلید** · Skip Link، محدود شدن فوکوس در مودال و Lightbox و بازگشت آن به عنصر آغازگر را با Tab، Shift+Tab و Escape تست کن.
  - شاهد: Skip Link در `App.tsx`/`styles.css`، تلهٔ فوکوس `a11y.ts` (با بررسی visibility واقعی بدون تکیه بر `offsetParent`)، رفع باگ سرقت فوکوس روی re-render در `Modal` (`ui.tsx`) و افزودن تله و بازگشت فوکوس به Lightbox در `ChatView.tsx` پیاده‌سازی و با `typecheck`/`build` تأیید شدند.
- [ ] **U03 — خوانایی** · تنظیم فونت، کنتراست بالا و `prefers-reduced-motion` را اعمال کن. در زوم ۲۰۰٪ کنترل‌های اصلی در دسترس بمانند.
  - وضعیت: قوانین CSS برای `[data-contrast="high"]`، `[data-density="compact"]` (تصحیح selector به `.msg`)، `--app-font` و `@media (prefers-reduced-motion: reduce)` در `styles.css` موجود است و زوم دسکتاپ تا ۲۰۰٪ پشتیبانی می‌شود. باقی‌مانده برای بستن تیک: کنترل‌های UI در Settings برای تغییر `data-contrast` و `data-density` و آزمون خوانایی در زوم ۲۰۰٪.
- [ ] **U04 — فارسی و انگلیسی** · رشته‌ها را به منابع ترجمه منتقل کن. ورود، چت و تنظیمات در RTL و LTR با متن ترکیبی، کد و URL درست نمایش داده شوند. کلید ترجمهٔ مفقود fallback داشته باشد.
  - وضعیت: ماژول `apps/ui/src/lib/i18n.ts` و قوانین جداسازی bidi روی `.body`/`.msg-rich` در `styles.css` آماده و در `p1-ui.test.mjs` تست شده‌اند. باقی‌مانده برای بستن تیک: انتقال رشته‌های ورود/چت/تنظیمات به `t(...)` و افزودن انتخابگر زبان در Settings (در حال حاضر فقط یک کلید در `App.tsx` متصل است).
- [ ] **U05 — فهرست پیام‌ها** · در [ChatView](apps/ui/src/components/ChatView.tsx) رندر را به محدودهٔ دید محدود کن. با بارگذاری تاریخچه، پیام مرجع جابه‌جا نشود و تعداد عناصر DOM با کل تاریخچه رشد نکند.
  - وضعیت: توابع کمکی `apps/ui/src/lib/virtualList.ts` نوشته و در `wave2-ui.test.mjs` تست واحد شده‌اند. باقی‌مانده برای بستن تیک: اتصال واقعی به `ChatView.tsx` برای محدودسازی DOM رندرشده.
- [ ] **U06 — تغییر فوری پیام** · ارسال، ویرایش و حذف را با حالت معلق، خطا و تلاش مجدد پوشش بده. شکست درخواست قابل بازیابی باشد و رسید WS پیام را دوباره نسازد.
  - وضعیت: ماشین وضعیت `apps/ui/src/lib/optimisticMessages.ts` نوشته و در `wave2-ui.test.mjs` تست واحد شده است. باقی‌مانده برای بستن تیک: اتصال به ارسال/ویرایش/حذف و دکمهٔ تلاش مجدد در `ChatView.tsx`.
- [ ] **U07 — حفظ وضعیت** · پیش‌نویس، دسته‌های باز، آخرین کانال هر سرور و موقعیت اسکرول پس از reload بازیابی شوند. تغییر حساب دادهٔ حساب قبلی را نشان ندهد.
  - وضعیت: ماژول ایزوله‌شدهٔ `apps/ui/src/lib/viewState.ts` (با رفع باگ کپی سطحی) نوشته و در `p1-ui.test.mjs` تست واحد شده است. باقی‌مانده برای بستن تیک: اتصال به `Shell.tsx` و `ChatView.tsx`.
- [ ] **U08 — آپلود** · درصد پیشرفت و لغو را روی شبکهٔ کند تست کن. لغو انتقال را متوقف کند و پیام ناقص منتشر نشود.
  - وضعیت: تابع `apps/ui/src/lib/uploadProgress.ts` نوشته شده است. باقی‌مانده برای بستن تیک: اتصال به مسیر آپلود فایل و نمایش نوار پیشرفت و دکمهٔ لغو در `ChatView.tsx`.
- [ ] **U09 — PWA** · [آیکون maskable](apps/ui/public/manifest.webmanifest) و [کش آفلاین](apps/ui/public/sw.js) را بررسی کن. پوسته پس از یک بار بارگذاری آفلاین باز شود، دادهٔ خصوصی کش عمومی نشود و حالت Hybrid Outage حفظ شود.
  - وضعیت: آیکون‌های `maskable` در `manifest.webmanifest` تنظیم شده‌اند. باقی‌مانده برای بستن تیک: پیاده‌سازی کش آفلاین پوسته در `apps/ui/public/sw.js` (با مستثنی کردن `/api/` و `/ws` و حفظ Hybrid Outage) و آزمون باز شدن آفلاین.
- [ ] **V01 — تماس گروهی** · UI را به `POST /api/groups/{id}/call-token` وصل کن. دو عضو بتوانند تماس صوتی و تصویری را آغاز و ترک کنند. غیرعضو توکن نگیرد.
  - وضعیت: مسیر سرور `POST /api/groups/{id}/call-token` پیاده‌سازی و با دو عضو مجاز + رد غیرعضو (`403`) تست شده است. باقی‌مانده برای بستن تیک: اتصال UI تماس صوتی/تصویری گروهی در `Shell.tsx`/`CallLayer.tsx`.
- [ ] **V02 — بازیابی تماس** · هنگام قطع موقت بنر اتصال مجدد و تلاش محدود نمایش بده. بازگشت شبکه ترک رسانهٔ تکراری نسازد و خروج دستی تلاش‌ها را متوقف کند.
  - وضعیت: `CallReconnectController` در `apps/ui/src/lib/callReconnect.ts` نوشته و در `p1-ui.test.mjs` تست واحد شده است. باقی‌مانده برای بستن تیک: اتصال به `voice.ts`/`call.ts` و نمایش بنر اتصال مجدد در UI.

### کیفیت و انتشار

- [ ] **Q03 — ابزارهای UI** · ESLint و Prettier را با فرمان بررسی در CI یکپارچه کن. نمونهٔ خطادار باید شکست بخورد. تغییر قالب فایل‌های نامرتبط را جدا نگه دار.
  - وضعیت: ESLint و Prettier در `apps/ui/package.json` و `.github/workflows/ci.yml` اجرا می‌شوند. باقی‌مانده برای بستن تیک: گسترش `lint` و `format:check` برای پوشش فایل‌های اصلی `apps/ui/src/**/*.{ts,tsx}` (در حال حاضر `lint` فقط ۴ فایل `.mjs` تست و `format:check` فقط ۲ فایل پیکربندی را بررسی می‌کند).
- [ ] **Q04 — آزمون خودکار** · Vitest و Testing Library، گزارش پوشش و E2E تماس و اشتراک صفحه را در CI اجرا کن. سناریوی LiveKit در محیط تست با شکست قابل تشخیص و گزارش خطا اجرا شود.
  - وضعیت: Vitest، Testing Library، گزارش پوشش `test:coverage` و هر ۴ مجموعه تست `.test.mjs` به `.github/workflows/ci.yml` اضافه شدند. باقی‌مانده برای بستن تیک: اجرای سناریوی E2E تماس و اشتراک صفحه با سرویس LiveKit در CI.
- [x] **Q05 — وابستگی‌ها** · cargo-audit یا cargo-deny، npm audit و یکی از Dependabot یا Renovate را تنظیم کن. گزارش و سیاست شکست قابل بررسی باشند.
  - شاهد: `.github/dependabot.yml` (Cargo ریشه و دسکتاپ، npm برای `apps/ui` و `apps/desktop`، Docker و GitHub Actions) و job `dependency-audit` در `.github/workflows/security.yml` (`rustsec/audit-check@v2` روی هر دو `Cargo.lock` و `npm audit --audit-level=high` روی هر دو بستهٔ npm) تنظیم شدند.
- [ ] **Q06 — زنجیرهٔ ساخت** · CodeQL، Trivy و digest ثابت تصاویر پایه را بررسی کن. برای خروجی آزمایشی SBOM و منشأ ساخت مطابق هدف مستند SLSA تولید و تطبیق بده.
  - وضعیت: jobهای `codeql` (JS/TS با `build-mode: none` و Rust با `cargo check`) و `trivy-fs` (خروجی SARIF در GitHub Security) در `.github/workflows/security.yml` اصلاح شدند. باقی‌مانده برای بستن تیک: پین کردن digest ثابت تصاویر پایه در Dockerfile/Compose و تولید و راستی‌آزمایی SBOM و SLSA provenance.
- [ ] **R01 — بسته‌بندی** · ناشر، کپی‌رایت، دسته، توضیحات کوتاه و بلند، دستهٔ لینوکس و چیدمان DMG را بررسی کن. در NSIS حفظ داده پیش‌فرض باشد و پاک‌سازی فقط با انتخاب کاربر تست شود.
  - وضعیت: متادیتای کامل بسته‌بندی و چیدمان DMG/NSIS در `apps/desktop/src-tauri/tauri.conf.json` ثبت شده است. باقی‌مانده برای بستن تیک: آزمون نصب، حفظ دادهٔ پیش‌فرض و پاک‌سازی انتخابی در نصاب NSIS روی ویندوز.
- [ ] **R02 — خروجی نسخه** · Windows و Linux روی ARM64 را به ماتریس ساخت اضافه کن. نصب هر دو را آزمایش کن و تطابق `SHA256SUMS` با فایل‌های نهایی و وجود CHANGELOG نسخه را بررسی کن.
  - وضعیت: `ubuntu-24.04-arm` (با `NO_STRIP=true`) و `windows-11-arm` (با `--bundles nsis`)، تولید/راستی‌آزمایی `SHA256SUMS` در `.github/workflows/release.yml` و `CHANGELOG.md` آماده شدند. باقی‌مانده برای بستن تیک: اجرای ساخت واقعی ARM64 و آزمون نصب روی سیستم‌های هدف.

## P2 — گسترش قابلیت‌ها

### چت و رسانه

- [ ] **C01 — انتخابگرها** · [ایموجی](apps/ui/src/components/EmojiPicker.tsx) یونیکد، رنگ پوست، موارد اخیر و تکمیل `:emoji:` و `#channel` با صفحه‌کلید کار کنند. جستجو و ارسال GIF با یکی از Tenor، Giphy یا Klipy و خطای سرویس تست شود.
  - وضعیت: توابع کمکی `emojiHelper.ts` و `gifSearch.ts` نوشته و تست واحد شده‌اند. باقی‌مانده برای بستن تیک: اتصال به `EmojiPicker.tsx` و composer در `ChatView.tsx`.
- [ ] **C02 — جستجوی سرور** · ترکیب `from:`، `in:`، `has:file/image/link`، `before:` و `after:` فقط نتایج مجاز در بازهٔ انتخابی را برگرداند (S08).
  - وضعیت: مسیر `GET /api/guilds/{id}/search` در `p2_features.rs` با فشار فیلترها و FTS5 به SQL، rate-limit و بررسی `PERM_VIEW_CHANNEL` پیاده‌سازی و تست شده است. باقی‌مانده برای بستن تیک: اتصال رابط کاربری جستجوی سرور به این مسیر و فیلترهای ترکیبی.
- [ ] **C03 — نظرسنجی** · ساخت، رأی، شمارش و پایان را با دو حساب تست کن. رأی پس از پایان رد شود.
  - وضعیت: جداول و مسیرهای سمت سرور (`p2_features.rs` با کنترل نوع کانال، timeout، بستن توسط creator/mod و رأی‌دهی تراکنشی) پیاده‌سازی و تست شده‌اند. باقی‌مانده برای بستن تیک: کامپوننت UI ساخت، رأی‌دهی و بستن نظرسنجی در چت.
- [ ] **C04 — فوروارد و نشانک** · فوروارد به مقصد مجاز و افزودن و حذف نشانک مستقل از Saved Messages را تست کن. لغو دسترسی محتوای اصلی را از طریق نشانک آشکار نکند.
  - وضعیت: نشانک‌های سمت سرور (`GET/PUT/DELETE /api/bookmarks` با بررسی مجدد `PERM_VIEW_CHANNEL` و حفظ فیلدهای E2EE) پیاده‌سازی و تست شده‌اند. باقی‌مانده برای بستن تیک: مسیر/UI فوروارد پیام و پنل نمایش نشانک‌ها در UI.
- [ ] **C05 — مرز خوانده‌نشده** · خط NEW و Jump to Unread به اولین پیام خوانده‌نشده برسند، حتی وقتی پیام خارج از صفحهٔ فعلی است (U05).
  - وضعیت: تابع کمکی `unreadBoundary.ts` نوشته و تست واحد شده است. باقی‌مانده برای بستن تیک: اتصال خط NEW و دکمهٔ Jump to Unread در `ChatView.tsx`.
- [ ] **C06 — تاریخچهٔ ویرایش** · نسخه‌ها با زمان صحیح و ترتیب مشخص فقط به کاربران مجاز نمایش داده شوند.
  - وضعیت: ثبت تراکنشی نسخهٔ قبلی در `api::edit_message` و مسیر `GET /api/messages/{mid}/edits` با بررسی `PERM_VIEW_CHANNEL` پیاده‌سازی و تست شده است. باقی‌مانده برای بستن تیک: نمایش تاریخچهٔ ویرایش در UI پیام‌ها.
- [ ] **C07 — پیام صوتی** · مدت و متادیتا پس از بارگذاری مجدد حفظ شوند. شکل موج با پخش در سرعت‌های ۱، ۱٫۵ و ۲ برابر همگام باشد.
  - وضعیت: تابع کمکی `voiceNote.ts` نوشته و تست واحد شده است. باقی‌مانده برای بستن تیک: ضبط/پخش پیام صوتی با شکل موج و انتخابگر سرعت در `ChatView.tsx`.
- [ ] **C08 — Markdown** · برای تیترهای ۱ تا ۳، زیرنویس، هر دو نوع فهرست، لینک متنی، زیرخط، نقل‌قول چندخطی و زمان نسبی تست رندر بنویس. لینک نامعتبر اجرا نشود (D06).
  - وضعیت: اعتبارسنجی لینک‌های نامعتبر تست شده است. باقی‌مانده برای بستن تیک: پیاده‌سازی رندر و تست‌های تیتر ۱–۳، زیرنویس (`-#`)، فهرست‌ها، زیرخط (`__...__`) و زمان نسبی (`<t:...>`) در `apps/ui/src/lib/markdown.ts`.
- [ ] **C09 — تردها** · فهرست کانال، ترد خصوصی، آرشیو و قفل خودکار را با عضو و غیرعضو تست کن. ویرایش، حذف، واکنش و فایل در ترد فعال از مجوزها پیروی کنند.
  - وضعیت: مسیرهای سرور ترد خصوصی و وضعیت قفل/آرشیو (`threads_bots_rpc.rs` + محدودسازی `list_threads`، پخش WS و Push ترد خصوصی به اعضا/مدیران در `community.rs` و رفع خطای `UNIQUE` در ترد دوم) پیاده‌سازی و تست شدند. باقی‌مانده برای بستن تیک: زمان‌بند آرشیو/قفل خودکار و رابط کاربری ساخت/مدیریت ترد خصوصی در UI.
- [ ] **V03 — ضبط Wayland** · در [مسیر اشتراک صفحه](apps/ui/src/lib/streams.ts) انتخاب از طریق portal و PipeWire را تست کن. لغو انتخاب و پایان اشتراک منابع را آزاد کنند و X11 همچنان کار کند.
  - وضعیت: `screen_capture_capabilities` در `apps/desktop/src-tauri/src/lib.rs` و `stopScreenShare` / `classifyScreenShareError` در `apps/ui/src/lib/streams.ts` پیاده‌سازی و تست واحد شدند. باقی‌مانده برای بستن تیک: آزمون تعاملی پنجرهٔ انتخاب `xdg-desktop-portal` روی دسکتاپ گرافیکی Wayland.
- [ ] **V04 — ضبط ویندوز** · Windows.Graphics.Capture یا DXGI را برای پنجره، بازی تمام‌صفحه و صدای سیستم آزمایش کن. مصرف CPU و نرخ فریم را با مسیر فعلی مقایسه کن و مسیر جایگزین را مستند کن.
  - وضعیت: بک‌اند DXGI Desktop Duplication (`screen/dxgi.rs` با بررسی `AttachedToDesktop`، `GetDesc`/فرمت BGRA8/stride، رد فریم‌های فقط-موس، بازیابی دوره‌ای DXGI پس از fallback موقت به GDI در `gdi.rs` و پروب امن WASAPI با RAII `CoUninitialize`) پیاده‌سازی و در `docs/V04_WINDOWS_CAPTURE.md` مستند شد. باقی‌مانده برای بستن تیک: اتصال جریان واقعی صدای WASAPI به اشتراک بومی (در حال حاضر `audio: false` است) و بنچمارک زندهٔ بازی تمام‌صفحه DirectX/Vulkan روی نشست دسکتاپ تعاملی.
- [ ] **V05 — اشتراک انتخابی** · روی هر سه سیستم‌عامل اشتراک پنجره و صدای همان برنامه را جدا از کل نمایشگر بررسی کن. محدودیت پلتفرم صریح باشد. هزینهٔ انتقال JPEG از IPC و گزینهٔ جایگزین را اندازه بگیر.
  - وضعیت: گزارش محدودیت‌های پلتفرم (`screen_capture_capabilities`) و تحلیل هزینهٔ انتقال در `docs/V05_SELECTIVE_CAPTURE.md` ثبت شدند. باقی‌مانده برای بستن تیک: آزمون تعاملی اشتراک پنجره و صدای برنامه در نشست گرافیکی روی هر سه سیستم‌عامل.
- [ ] **V06 — دوربین** · انتخاب دستگاه و کیفیت، محو کردن و پس‌زمینهٔ مجازی در پیش‌نمایش و تماس یکسان باشند. جداسازی دستگاه خطای قابل بازیابی بدهد.
  - وضعیت: ماژول مشترک `camera.ts` (با رفع race در قطع هم‌زمان، حفظ نسبت تصویر، تشخیص قطع تنها دوربین و عدم راه‌اندازی مجدد سخت‌افزار با تغییر رنگ پس‌زمینه) به `SettingsModal.tsx`، `voice.ts` و `call.ts` متصل و تست شده است. باقی‌مانده برای بستن تیک: جایگزینی برش بیضی ثابت با سگمنتیشن واقعی شخص (ML segmentation) برای محو کردن و پس‌زمینهٔ مجازی.
- [x] **V07 — تماشای استریم** · تصویر بندانگشتی پیش از Watch و وضعیت کانال صوتی برای افراد مجاز نمایش داده شوند. Popout و PiP با پایان تماس بسته شوند.
  - شاهد: مسیرهای `GET/PUT /api/v1/channels/{id}/voice-status` (با بررسی رمز کانال، مسدودسازی بندانگشتی متنی در سرورهای E2EE، الزام عضویت فعال در ویس، اعتبارسنجی magic bytes و rate-limit) در `api.rs`/`hub.rs` و `streamWatch.ts`/`VoiceView.tsx`/`ScreenShareView.tsx` (عدم آپلود بندانگشتی در E2EE، ثبت فقط صفحهٔ محلی، حفظ PiP/Popout هنگام تغییر کانال، همگام‌سازی `leavepictureinpicture` و بستن خودکار در پایان استریم/تماس و `beforeunload`) پیاده‌سازی و در تست‌های سرور و UI تأیید شدند.
- [ ] **V08 — حین بازی** · Overlay و Push-to-Mute را با تغییر فوکوس تست کن. رها کردن کلید حالت قبلی میکروفون را برگرداند.
  - وضعیت: `PushToMuteController` در `apps/ui/src/lib/pushToMute.ts` نوشته و تست واحد شده است. باقی‌مانده برای بستن تیک: اتصال Push-to-Mute به `voice.ts`/`call.ts` و پیاده‌سازی Overlay حین بازی.

### یکپارچه‌سازی و شخصی‌سازی

- [ ] **B01 — بات‌ها** · دعوت OAuth2 با مجوز محدود، فرمان slash، دکمه، Select، Modal و پاسخ ephemeral را با دو کاربر تست کن. پاسخ خصوصی فقط برای درخواست‌کننده دیده شود.
  - وضعیت: مسیرهای سرور فرمان slash و تعامل ephemeral (`threads_bots_rpc.rs` با بررسی عضویت بات در سرور، جلوگیری از جعل `response_content` توسط کاربر عادی و ارسال رویداد `interaction.create`) پیاده‌سازی و تست شدند. باقی‌مانده برای بستن تیک: جریان دعوت OAuth2 با مجوز محدود و کامپوننت‌های تعاملی دکمه/Select/Modal در UI.
- [ ] **B02 — Rich Presence** · از طریق IPC محلی جزئیات بازی یا IDE و Join را با رضایت کاربر نمایش بده. با قطع برنامه یا غیرفعال کردن قابلیت، وضعیت پاک شود.
  - وضعیت: مسیرهای REST سمت سرور (`GET/PUT/DELETE /api/v1/me/rich-presence` + پاک‌سازی هنگام قطع اتصال کاربر در `api.rs`) پیاده‌سازی و تست شدند. باقی‌مانده برای بستن تیک: سوکت IPC محلی دسکتاپ برای بازی‌ها/IDE و نمایش/دکمهٔ Join در UI.
- [ ] **B03 — حساب‌های متصل** · اتصال و قطع GitHub، Spotify، Steam و Twitch و کنترل نمایش پروفایل را جدا تست کن. Listen Along پس از قطع Spotify متوقف شود.
  - وضعیت: جدول و CRUD سمت سرور `GET/PUT/DELETE /api/me/connections/{provider}` در `p2_features.rs` پیاده‌سازی شده است. باقی‌مانده برای بستن تیک: اتصال واقعی OAuth برای هر ارائه‌دهنده، نمایش در پروفایل UI و قابلیت Spotify Listen Along.
- [ ] **B04 — حالت استریمر** · هنگام اشتراک صفحه کد دعوت، اطلاعات حساس و اعلان صوتی پنهان یا غیرفعال شوند. پس از پایان، تنظیم قبلی بازگردد.
  - وضعیت: `StreamerModeController` در `apps/ui/src/lib/streamerMode.ts` نوشته و تست واحد شده است. باقی‌مانده برای بستن تیک: اتصال به اشتراک صفحه، اعلان‌ها و پنهان‌سازی لینک‌های دعوت در UI.
- [ ] **B05 — نمایش و پروفایل** · انتخاب Compact یا Cozy و ساعت ۱۲ یا ۲۴ ساعته حفظ شود. ضمایر، بیو و بنر هر سرور مستقل باشند و وضعیت موقت در زمان تعیین‌شده منقضی شود.
  - وضعیت: مسیرهای سرور پروفایل اختصاصی هر سرور (با اعتبارسنجی `banner_url`) و وضعیت زمان‌دار در `p2_features.rs` پیاده‌سازی و تست شدند. باقی‌مانده برای بستن تیک: کنترل‌های UI برای Compact/Cozy، ساعت ۱۲/۲۴، پروفایل هر سرور و وضعیت موقت.
- [ ] **B06 — حریم خصوصی DM** · دریافت پیام از عضو غیر‌دوست سرور مشترک با تنظیم کاربر کنترل شود. مسدودسازی در هر دو حالت مقدم باشد.
  - وضعیت: مسیر سرور `GET/PUT /api/me/privacy` و اعمال fail-closed در `dm.rs` با تقدم مسدودسازی پیاده‌سازی و تست شده است. باقی‌مانده برای بستن تیک: کلید تنظیم حریم خصوصی DM در `SettingsModal.tsx`.
- [ ] **A08 — ورود سازمانی** · ورود OAuth2/OIDC و SSO را با ارائه‌دهندهٔ آزمایشی بررسی کن. لغو ورود و شناسهٔ تکراری اتصال ناخواستهٔ حساب ایجاد نکنند.
  - وضعیت: ماژول `crates/server/src/oidc.rs` به پیاده‌سازی واقعی OIDC با فهرست ارائه‌دهندگان پیکربندی‌شده (`TISCORD_OIDC_PROVIDERS`، fail-closed `403` در نبود پیکربندی)، PKCE `S256`، `nonce`، تبادل سمت سرور `code`، اعتبارسنجی رمزنگاری‌شدهٔ ID Token (JWKS/HS256) و 2FA بازنویسی و با یک IdP محلی امضاشده در `oidc_sso_cancellation_and_duplicate_subject_defense` تست شد. باقی‌مانده برای بستن تیک: دکمه‌های ورود/اتصال SSO در UI و آزمون با یک ارائه‌دهندهٔ OIDC واقعی.
- [ ] **D12 — شبکهٔ سفارشی** · HTTP Proxy، SOCKS5 و CA سفارشی را با اتصال موفق و گواهی نامعتبر تست کن. دامنهٔ اثر بر HTTP، WS و رسانه مشخص باشد.
  - وضعیت: ماژول `apps/desktop/src-tauri/src/network.rs` (با پشتیبانی `from_pem_bundle`، حذف اطلاعات احراز هویت proxy از `scope_report` و گزارش صادقانهٔ دامنهٔ اثر) و تست‌های HTTP/SOCKS5/Custom CA پاس شده‌اند. باقی‌مانده برای بستن تیک: اعمال واقعی پروکسی و CA سفارشی روی WebView/WS و updater دسکتاپ + رابط کاربری تنظیمات شبکه.
- [ ] **R03 — مدیر بسته** · برای Homebrew Cask، Winget، Scoop، Flatpak/Flathub و AUR بسته یا manifest آزمایشی آماده کن. نصب، ارتقا و حذف هر مقصد را پیش از ارسال عمومی ثبت کن (R02).
  - وضعیت: مانیفست‌های هر ۵ مدیر بسته اصلاح شدند (Winget چندفایلی ۱.۶ با `Scope: user`، Scoop با `#/dl.7z`، Homebrew دو-معماری با `zap`، AUR با `provides`/`conflicts`/`!strip` و Flatpak روی runtime 48 بدون `--talk-name` ممنوعه). باقی‌مانده برای بستن تیک: پر کردن هش‌های نسخهٔ واقعی از `SHA256SUMS`، تکمیل بسته‌بندی Flatpak (`.desktop`/icon/metainfo/WebKitGTK) و آزمون نصب/ارتقا/حذف روی هر مقصد.

## طرح‌های نیازمند تصمیم معماری

برای هر طرح، وضعیت فعلی با شاهد کد، گزینه‌ها، هزینه، ریسک، روش مهاجرت و بازگشت، و اولین آزمایش قابل اندازه‌گیری را ثبت کن.

- [x] **T01 — تکامل E2EE** · مدل epoch، سقف دستگاه‌ها، fan-out و پایان prekey را با MLS و Double Ratchet از نظر محرمانگی گذشته و بازیابی پس از افشای کلید مقایسه کن. محدودیت‌های تضمین‌شده و فرضیات را جدا بنویس.
  - شاهد: سند تصمیم معماری در `docs/T01_E2EE_EVOLUTION.md` ثبت شد.
- [x] **T02 — تاریخچهٔ چنددستگاهی** · محدودهٔ پشتیبان Vault، انتقال امن تاریخچه به دستگاه جدید، بازیابی و اثر حذف دستگاه بر کلیدهای گذشته و آینده را مشخص کن.
  - شاهد: سند تصمیم معماری در `docs/T02_MULTI_DEVICE_HISTORY.md` ثبت شد.
- [x] **T03 — ذخیره‌سازی و مقیاس** · PostgreSQL، S3، Redis Pub/Sub و Retention/TTL را مستقل بررسی کن. حفظ حالت تک‌نود SQLite و فایل محلی، سازگاری چندنودی و آزمون بازیابی داده را پوشش بده.
  - شاهد: سند تصمیم معماری در `docs/T03_STORAGE_AND_SCALE.md` ثبت شد.
- [x] **T04 — فشرده‌سازی** · gzip، Brotli و WebSocket permessage-deflate را با بار نمونه از نظر پهنای باند، تأخیر، مصرف CPU و خطر فشرده‌سازی دادهٔ حساس مقایسه کن.
  - شاهد: سند تصمیم معماری در `docs/T04_COMPRESSION.md` ثبت شد.
- [x] **T05 — موبایل بومی** · برای iOS با CallKit و Android با ConnectionService سناریوهای تماس در پس‌زمینه، قفل صفحه، تغییر شبکه و مصرف باتری را تعریف کن.
  - شاهد: سند تصمیم معماری در `docs/T05_NATIVE_MOBILE.md` ثبت شد.
