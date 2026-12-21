# SPDX-License-Identifier: AGPL-3.0-or-later
"""A Settings form that is not saved, or a test notification, never empties what was filled in."""
from unittest import mock

import _env  # noqa: F401

from bro import core, selfcheck
from test_security import PW, WebBase

MAIL = {"mail_method": "smtp", "smtp_host": "smtp.example.org", "smtp_port": "587", "smtp_security": "starttls",
        "smtp_user": "nas@example.org", "smtp_password": "typed-mail-pw", "mail_to": "me@example.org",
        "mail_from": "", "ntfy_url": "", "ntfy_token": "", "alert_hours": "72", "report_day": "0"}


class FormBase(WebBase):
    def setUp(self):
        super().setUp()
        self.login()

    def post(self, path, **extra):
        data = dict(MAIL, csrf=self.csrf("/settings"), **extra)
        return self.c.post(path, data=data)


class KeepsTheForm(FormBase):
    def test_save_without_password_keeps_everything_typed(self):
        r = self.post("/settings")
        self.assertEqual(r.status_code, 400)
        page = r.get_data(as_text=True)
        self.assertIn("needs your current password", page)
        self.assertIn('value="smtp.example.org"', page)
        self.assertIn('value="me@example.org"', page)
        self.assertIn('value="typed-mail-pw"', page)  # what was just typed comes back, so no typing it twice
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        self.assertEqual(core.settings()["smtp_host"], "")  # and nothing was saved

    def test_with_password_it_saves(self):
        r = self.post("/settings", current_pw=PW)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(core.settings()["smtp_host"], "smtp.example.org")
        self.assertEqual(core.settings()["smtp_password"], "typed-mail-pw")

    def test_disk_temperatures_on_and_off(self):
        self.assertTrue(core.settings()["disk_temps"])  # on by default
        self.post("/settings", current_pw=PW)
        self.assertFalse(core.settings()["disk_temps"])
        self.post("/settings", current_pw=PW, disk_temps="1", temp_alert_c="52")
        self.assertTrue(core.settings()["disk_temps"])
        self.assertEqual(core.settings()["temp_alert_c"], 52)

    def test_an_early_problem_still_keeps_the_later_fields(self):
        r = self.post("/settings", ntfy_url="http://ntfy.example.org/x", ntfy_token="tok", current_pw=PW)
        page = r.get_data(as_text=True)
        self.assertIn("an ntfy token is only sent to an https:// address", page)
        self.assertIn('value="smtp.example.org"', page)  # read after the ntfy fields
        self.assertIn('value="tok"', page)

    def test_a_saved_secret_is_never_put_in_the_page(self):
        with core.mutate() as st:
            st["settings"]["smtp_password"] = "saved-secret"
        r = self.post("/settings", smtp_password="")
        self.assertNotIn("saved-secret", r.get_data(as_text=True))


class TestNotification(FormBase):
    def test_uses_what_is_filled_in_and_saves_nothing(self):
        with mock.patch.object(core, "send_mail") as mail:
            r = self.post("/notify-test")
        self.assertEqual(r.status_code, 200)
        s = mail.call_args[0][0]
        self.assertEqual((s["smtp_host"], s["smtp_password"], s["mail_to"]),
                         ("smtp.example.org", "typed-mail-pw", "me@example.org"))
        page = r.get_data(as_text=True)
        self.assertIn("email: sent.", page)
        self.assertIn("not saved yet", page)
        self.assertIn('value="smtp.example.org"', page)
        self.assertEqual(core.settings()["smtp_host"], "")

    def test_a_failed_test_keeps_the_form(self):
        with mock.patch.object(core, "send_mail", side_effect=OSError("connection refused")):
            page = self.post("/notify-test").get_data(as_text=True)
        self.assertIn("email: failed (connection refused)", page)
        self.assertIn('value="smtp.example.org"', page)
        self.assertIn('value="typed-mail-pw"', page)

    def test_saved_password_never_goes_to_a_new_server(self):
        with core.mutate() as st:
            st["settings"].update(smtp_host="old.example.org", smtp_user="nas@example.org",
                                  smtp_password="saved-secret", mail_to="me@example.org")
        with mock.patch.object(core, "send_mail") as mail:
            page = self.post("/notify-test", smtp_password="").get_data(as_text=True)
        self.assertEqual(mail.call_args[0][0]["smtp_password"], "")
        self.assertIn("The saved mail password was not used", page)
        self.assertEqual(core.settings()["smtp_password"], "saved-secret")

    def test_needs_the_form_token(self):
        self.assertEqual(self.c.post("/notify-test", data=MAIL).status_code, 400)

    def test_the_route_still_lives_in_selfcheck(self):
        self.assertTrue(callable(selfcheck.notify_test))


class ReportNow(FormBase):
    def test_uses_the_saved_settings_and_keeps_the_form(self):
        with core.mutate() as st:
            st["settings"].update(ntfy_url="https://ntfy.example.org/saved")
        with mock.patch.object(core, "send_ntfy") as ntfy, mock.patch.object(core, "send_mail") as mail:
            page = self.post("/report-now", ntfy_url="https://ntfy.example.org/saved").get_data(as_text=True)
        self.assertEqual(ntfy.call_args[0][0]["ntfy_url"], "https://ntfy.example.org/saved")
        mail.assert_not_called()  # the typed mail address is not saved: the report does not go there
        self.assertIn("the report used the saved ones", page)
        self.assertIn('value="smtp.example.org"', page)


class SavedSecretMarks(FormBase):
    def test_remove_saved_password_only_for_a_saved_one(self):
        page = self.post("/notify-test").get_data(as_text=True)
        self.assertNotIn("Remove the saved mail password", page)  # typed, not saved: nothing to remove
        with core.mutate() as st:
            st["settings"]["smtp_password"] = "saved-secret"
        self.assertIn("Remove the saved mail password", self.c.get("/settings").get_data(as_text=True))

    def test_save_after_a_test_goes_to_settings_not_to_the_test(self):
        page = self.post("/notify-test").get_data(as_text=True)
        self.assertIn('action="/settings" id="settings-form"', page)
