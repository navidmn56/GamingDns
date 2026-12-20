# Gaming DNS — ثبت خودکار آی‌پی، سهمیه ۱۰ گیگ و تست زنده برای 3X-UI (سنایی)

سیستمی امن، بدون وابستگی (فقط Python 3 استاندارد) و **بدون هیچ آی‌پی یا توکن ثابت داخل گیت‌هاب** که به مشتریان پنل سنایی اجازه می‌دهد از داخل صفحه ساب خود (`/etc/3x-ui/sub_templates/velora/`):
1. با **یک کلیک** آی‌پی اینترنت خود را ثبت کنند (بدون ورودی دستی).
2. قبل از تنظیم DNS روی دستگاه، **تست ۴ مرحله‌ای اتصال** بگیرند (اشتراک، فایروال ایران، تفکیک گیم و گوگل، پروکسی بازی‌ها).
3. تا **۱۰ گیگابایت سهمیه DNS گیمینگ** روی اشتراک فعال استفاده کنند (با ریست خودکار در تمدید).

## امنیت، ضد DPI و سلامت ترافیک روزمره

- **دیتابیس `x-ui.db` فقط‌خواندنی است (`?mode=ro`)** و هیچ تغییری در پنل سنایی، `xray`، `kariz` یا `backpack` داده نمی‌شود.
- **فقط دامنه‌های تحریمی گیم و ابزارهای 403** (Riot، EA، Epic/Fortnite، Activision/CoD، PSN، Xbox، Ubisoft، Rockstar، Supercell، Anti-Cheat و...) از سرور پروکسی رد می‌شوند ([`gaming_domains.txt`](backend/shared/gaming_domains.txt)).
- دامنه‌های فیلترشده داخلی یا سایت‌های عادی (مثل Google) و CDNهای حجیم دانلود بازی (`dl.playstation.net`، `steamcontent.com`، `assets*.xboxlive.com`) با قانون `@direct` **مستقیم از IP اینترنت خود کاربر** باز می‌شوند تا هم وب‌گردی قطع نشود و هم سهمیه ۱۰ گیگ هدر نرود.
- ارتباط بین سرور خارج، پروکسی SNI و سرور ایران روی **HTTPS با TLS Pinning + امضای HMAC-SHA256** رمزنگاری شده است، پورت `53` در فایروال حالت Stealth (`DROP`) دارد و Unbound در صورت باز بودن پورت `853` از **DNS-over-TLS** استفاده می‌کند.

## نصب یک‌خطی با اسکریپت جامع (`install.sh`)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh)
```

با اجرای این دستور منوی تعاملی باز می‌شود:
1. راه‌اندازی **سرور ایران** (Unbound + dnsdist + ipset + Agent + صدور دستور یک‌خطی جفت‌سازی `--setup-foreign` و `--setup-sni`)
2. راه‌اندازی **سرور خارج — پنل سنایی** (بررسی `x-ui.db` فقط‌خواندنی، نصب API و استقرار خودکار قالب در `/etc/3x-ui/sub_templates/velora/index.html`)
3. راه‌اندازی **سرور پروکسی SNI گیمینگ** (Nginx Stream `:443` + شمارنده حجم ۱۰ گیگ)
4. **غیرفعال‌سازی موقت** (بازگشت فوری صفحه ساب مشتری به حالت عادی)
5. **فعال‌سازی مجدد**
6. **حذف کامل سرویس** (تکی یا هم‌زمان از هر دو سرور ایران و خارج، بدون دست‌زدن به `x-ui.db`)
7. بررسی وضعیت سرویس‌ها

> راهنمای قدم‌به‌قدم فارسی: [`SETUP_GUIDE_FA.md`](SETUP_GUIDE_FA.md)

## ساختار پروژه

| مسیر | نقش |
|---|---|
| [`install.sh`](install.sh) | اسکریپت جامع نصب، جفت‌سازی تک‌خطی، غیرفعال‌سازی و حذف کامل |
| [`index.html`](index.html) | قالب ساب سنایی با ثبت ۱-کلیکی IP، نوار سهمیه ۱۰ گیگ و تست ۴ مرحله‌ای |
| [`backend/shared/gaming_domains.txt`](backend/shared/gaming_domains.txt) | لیست تفکیک‌شده دامنه‌های گیم + `@direct` برای دانلودهای حجیم |
| [`backend/shared/render_dns_configs.py`](backend/shared/render_dns_configs.py) | تولیدکننده کانفیگ Unbound / dnsdist / Nginx و سوئیچر ایمن HTML |
| [`backend/iran-agent/iran_dns_agent.py`](backend/iran-agent/iran_dns_agent.py) | ایجنت سرور ایران (TLS + HMAC + `ipset` + تست زنده + سهمیه ۱۰ گیگ) |
| [`backend/foreign-api/foreign_dns_api.py`](backend/foreign-api/foreign_dns_api.py) | اعتبارسنجی `x-ui.db` (فقط‌خواندنی) + `/api/dns/status`, `/register`, `/remove`, `/test` |
| [`backend/sni-agent/sni_usage_agent.py`](backend/sni-agent/sni_usage_agent.py) | مانیتورینگ لاگ Nginx Stream و ارسال مصرف هر IP برای سهمیه ۱۰ گیگ |
| [`backend/tests/test_e2e.py`](backend/tests/test_e2e.py) | تست سرتاسری خودکار |

## تست محلی

```bash
python backend/tests/test_e2e.py   # خروجی: ALL E2E TESTS PASSED
```
