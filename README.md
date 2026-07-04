# سیستم مدیریت بارنامه IMS

## راه‌اندازی روی Railway

### ۱. آپلود روی GitHub
```bash
git init
git add .
git commit -m "first commit"
git remote add origin https://github.com/USERNAME/REPO.git
git push -u origin main
```

### ۲. اجرا روی Railway
1. به [railway.app](https://railway.app) بروید
2. **New Project → Deploy from GitHub repo** را انتخاب کنید
3. ریپازیتوری را انتخاب کنید
4. در تنظیمات یک متغیر محیطی اضافه کنید:
   - `JWT_SECRET` = یک رشته تصادفی طولانی (مثلاً `my-super-secret-ims-2024`)

### ۳. ورود اولیه
- **نام کاربری:** `admin`
- **رمز عبور:** `admin1234`

> ⚠️ بعد از اولین ورود حتماً رمز ادمین را تغییر دهید!

## امکانات
- سیستم لاگین با JWT
- پنل مدیریت کاربران (فقط ادمین)
- افزودن / حذف کاربران
- تغییر رمز عبور کاربران
- دیتابیس SQLite (داده‌ها روی Railway ذخیره می‌شوند)
