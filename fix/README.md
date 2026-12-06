# AL FAREEQ — لوحة إدارة المنشآت والعمليات

منصة CRM إدارية لشركة **الفريق الأمني (AL FAREEQ Security Services)**:
لوحة تحكم عربية (RTL) مبنية كصفحة HTML مستقلة، وخادم API من Node/Express
مع قاعدة MySQL مُدارة عبر Drizzle.

> هذه النسخة مُصلَّحة أمنياً مقارنةً بالقالب الذي رافق المشروع. إن لم تكن
> تحتاج التفاصيل، ابدأ من [التشغيل](#التشغيل).

## التشغيل

```bash
pnpm install
pnpm dev          # تطوير، http://localhost:3000
pnpm build        # ينتج dist/public + dist/index.js
pnpm start        # تشغيل الإنتاج
```

أوامر أخرى:

```bash
pnpm check        # فحص الأنواع (tsc --noEmit)
pnpm test         # اختبارات vitest
pnpm db:generate  # توليد migration من drizzle/schema.ts
pnpm db:migrate   # تطبيق الـ migrations
```

## متغيّرات البيئة

| المتغيّر | مطلوب | الوصف |
| --- | --- | --- |
| `DATABASE_URL` | نعم | رابط MySQL، مثل `mysql://user:pass@host:3306/alfareeq` |
| `AL_FAREEQ_TOKEN_SECRET` | نعم في الإنتاج | سر HMAC لتوقيع الجلسات، **32 حرفاً على الأقل**. في التطوير يُولَّد سر مؤقت عند غيابه (تنتهي الجلسات عند إعادة التشغيل) |
| `AL_FAREEQ_ADMIN_EMAIL` | لا | بريد المدير الافتراضي `admin@alfareeq.local` |
| `AL_FAREEQ_ADMIN_PASSWORD` | نعم في الإنتاج | كلمة مرور المدير. تُولَّد وتُطبع مرة واحدة إن غابت في التطوير |
| `AL_FAREEQ_CORS_ORIGINS` | لا | origins مسموح لها فقط، مفصولة بفواصل. الافتراضي: نفس الأصل فقط |
| `AL_FAREEQ_SESSION_TTL_SECONDS` | لا | عمر الجلسة (افتراضي 43200 = 12 ساعة) |
| `AL_FAREEQ_TRUST_PROXY` | لا | `loopback` افتراضياً (لا يُصدَّق X-Forwarded-For إلا من نفس المضيف) |
| `AL_FAREEQ_LOGIN_MAX_ATTEMPTS` | لا | محاولات الدخول لكل حساب (افتراضي 5) |
| `AL_FAREEQ_LOGIN_WINDOW_MS` | لا | نافذة المحاولات (افتراضي 15 دقيقة) |
| `AL_FAREEQ_WRITE_MAX_REQUESTS` | لا | سقف الكتابات لكل مستخدم في الدقيقة |

في الإنتاج يرفض الخادم الإقلاع إن كان السر أو كلمة المرور من القيم الافتراضية
القديمة (`ChangeMe!2026`) أو أقصر من الحد الأدنى.

## الأدوار والصلاحيات

| العملية | مدير | موظف |
| --- | :---: | :---: |
| قراءة دليل المنشآت والمهام | ✅ | ✅ |
| إضافة/تعديل منشأة | ✅ | ❌ |
| حذف منشأة | ✅ | ❌ |
| استيراد CSV/XLSX، حذف الكل | ✅ | ❌ |
| إدارة الحسابات (إنشاء/إيقاف/إعادة رمز) | ✅ | ❌ |
| إدارة المهام وسجل العمليات | ✅ | ✅ |

الصلاحيات تُفرض على **الخادم**؛ إخفاء التبويب في الواجهة راحة للمستخدم فقط.
محاولة موظف لتعديل منشأة ترجع خطأ `403 forbidden`.

## الجلسات

- الدخول `POST /auth/login` يعيد توكناً موقّعاً (HMAC-SHA256) مرتبطاً بجلسة
  مخزّنة في جدول `app_sessions`، فالإبطال فوري.
- `POST /auth/logout` يلغي الجلسة ⇒ التوكن لا يُعاد استخدامه.
- `POST /auth/change-password` يغيّر كلمة المرور ويلغي بقية الجلسات.
- إيقاف حساب من لوحة الإدارة يلغي جلساته فوراً.
- كلمة مرور القالب الافتراضية (`ChangeMe!2026`) مرفوضة عند الدخول حتى
  تُستبدل (`403 password_change_required`).

## المزامنة الحية

- `POST /events/ticket` يعيد تذكرة أحادية الاستخدام (30 ثانية).
- `GET /events?ticket=…` يفتح مجرى SSE حقيقي يبثّ `refresh` عند أي تغيير،
  مع نبض-heartbeat كل 25 ثانية. التوكن **لا** يمرّ في الـURL.

## قبل النشر على الإنترنت

1. ضع الخدمة خلف HTTPS وعكس-proxy (nginx/Caddy) مع `X-Forwarded-For`.
2. عيّن `AL_FAREEQ_TOKEN_SECRET` و`AL_FAREEQ_ADMIN_PASSWORD` قويين.
3. نفّذ `pnpm db:migrate` (أو اترك الإنشاء التلقائي في الإقلاع يغطي الجداول الناقصة).
4. راجع `AL_FAREEQ_CORS_ORIGINS` إن كنت تستدعي الـAPI من نطاق آخر.
5. خُذ نسخة احتياطية من MySQL؛ الجداول `app_*` هي مصدر الحقيقة.
6. لا تشغّل جامع أخطاء التصفّح (debug collector) في الإنتاج: ملفه في
   `dev-tools/` ويُخدَم في وضع التطوير فقط.

## البنية

```
client/index.html            لوحة التحكم (صفحة واحدة، JS مضمّن)
client/public/IMG_3401.png   شعار الشركة
server/alfareeqApi.ts        واجهة AL FAREEQ (مصادقة، صلاحيات، جلسات، SSE)
server/_core/alFareeqConfig.ts  قراءة الأسرار ورفض القيم الافتراضية
server/_core/rateLimit.ts    محدِّد معدّل بنافذة منزلقة
server/_core/cors.ts         سياسة CORS بقائمة سماح صريحة
server/_core/index.ts        تهيئة Express والرؤوس الأمنية وCSP
drizzle/schema.ts            مخطط Drizzle (جداول المنصة + جداول app_*)
drizzle/0001_*.sql           migration جداول app_*
dev-tools/debug-collector.js  أداة تطوير فقط (ليست في حزمة الإنتاج)
```

> `server/db.ts` وجدول `users` يخصّان تسجيل الدخول عبر منصة Manus
> (OAuth) وهو منفصل عن حسابات اللوحة (`app_users`). اللوحة تستخدم
> `app_users` وكلمات مرورها.
