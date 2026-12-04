-- ============================================================
-- مرفقات البرنامج (Supabase Storage)
-- شغّله مرة واحدة: Supabase > SQL Editor > New query > الصق > Run
-- ينفع يتشغّل أكتر من مرة بدون ضرر.
-- ملاحظة: ده بيفترض إن جدول profiles فيه الأعمدة id (= معرّف المستخدم) و role
-- بالقيم: admin / accountant / viewer / pending
-- ============================================================

-- 1) الـbucket: خاص (private)، أقصى حجم للملف 10 ميجا، صور و PDF بس
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('attachments', 'attachments', false, 10485760,
        array['image/jpeg','image/png','image/webp','image/gif','image/heic','image/heif','application/pdf'])
on conflict (id) do update
  set public = false,
      file_size_limit = 10485760,
      allowed_mime_types = excluded.allowed_mime_types;

-- 2) دالة تجيب صلاحية المستخدم الحالي (security definer علشان ما تتأثرش بسياسات جدول profiles)
create or replace function public.att_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select role from public.profiles where id = auth.uid()
$$;
revoke all on function public.att_role() from public;
grant execute on function public.att_role() to authenticated;

-- 3) السياسات
--    القراءة (فتح المرفق / النسخة الاحتياطية): مدير + محاسب + مشاهدة فقط
--    الرفع والحذف: مدير + محاسب فقط
--    لا يوجد تعديل (update) على الملفات
drop policy if exists "att_read"   on storage.objects;
drop policy if exists "att_insert" on storage.objects;
drop policy if exists "att_delete" on storage.objects;

create policy "att_read" on storage.objects for select to authenticated
  using (bucket_id = 'attachments' and public.att_role() in ('admin','accountant','viewer'));

create policy "att_insert" on storage.objects for insert to authenticated
  with check (bucket_id = 'attachments' and public.att_role() in ('admin','accountant'));

create policy "att_delete" on storage.objects for delete to authenticated
  using (bucket_id = 'attachments' and public.att_role() in ('admin','accountant'));
