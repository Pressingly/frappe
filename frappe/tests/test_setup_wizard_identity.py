# Copyright (c) 2026, Frappe Technologies Pvt. Ltd. and Contributors
# License: MIT. See LICENSE
from contextlib import contextmanager
from unittest.mock import patch

import frappe
from frappe.desk.page.setup_wizard import setup_wizard
from frappe.desk.page.setup_wizard.setup_wizard import bind_identity_to_session
from frappe.tests import UnitTestCase

SESSION_USER = "wizard-session-user@example.com"
OTHER_USER = "wizard-other-user@example.com"
SYSTEM_MANAGER = ["System Manager"]
MEMBER = ["mPass Member"]


@contextmanager
def session_as(user: str, roles: list[str]):
	frappe.set_user(user)
	with patch.object(frappe, "get_roles", return_value=roles):
		yield


@contextmanager
def setup_pending():
	with (
		patch.object(frappe, "is_setup_complete", return_value=False),
		patch.object(setup_wizard, "get_setup_stages", return_value=[]),
		patch.object(setup_wizard, "process_setup_stages", return_value={"status": "ok"}) as process,
	):
		yield process


@contextmanager
def settings_pending():
	with (
		patch.object(frappe, "get_single") as get_single,
		patch.object(setup_wizard, "create_or_update_user") as create_or_update_user,
	):
		get_single.return_value.setup_complete = 0
		yield get_single.return_value, create_or_update_user


class TestSetupWizardIdentity(UnitTestCase):
	def tearDown(self):
		frappe.set_user("Administrator")

	def test_administrator_may_name_the_first_user(self):
		frappe.set_user("Administrator")
		self.assertEqual(bind_identity_to_session({"email": OTHER_USER}).email, OTHER_USER)

	def test_any_other_user_is_bound_to_their_session(self):
		frappe.set_user(SESSION_USER)
		bound = bind_identity_to_session({"email": OTHER_USER, "full_name": "Someone Else"})
		self.assertEqual(bound.email, SESSION_USER)
		self.assertEqual(bound.full_name, "Someone Else")

	def test_missing_email_stays_missing(self):
		frappe.set_user(SESSION_USER)
		self.assertIsNone(bind_identity_to_session({}).get("email"))

	def test_setup_complete_submits_the_session_user(self):
		submitted = {}

		def capture(stages, kwargs):
			submitted.update(kwargs)
			return {"status": "ok"}

		with session_as(SESSION_USER, SYSTEM_MANAGER), setup_pending() as process:
			process.side_effect = capture
			setup_wizard.setup_complete({"email": OTHER_USER, "full_name": "Someone Else"})

		self.assertEqual(submitted["email"], SESSION_USER)

	def test_initialize_never_updates_another_user(self):
		with session_as(SESSION_USER, SYSTEM_MANAGER), settings_pending() as (_, create_or_update_user):
			setup_wizard.initialize_system_settings_and_user(
				{}, {"email": OTHER_USER, "full_name": "Someone Else"}
			)

		self.assertEqual(create_or_update_user.call_args.args[0].email, SESSION_USER)


class TestSetupWizardAccess(UnitTestCase):
	def tearDown(self):
		frappe.set_user("Administrator")

	def test_endpoint_role_matches_the_setup_wizard_page(self):
		page_roles = [row.role for row in frappe.get_doc("Page", "setup-wizard").roles]
		self.assertEqual(page_roles, [setup_wizard.SETUP_WIZARD_ROLE])

	def test_setup_complete_rejects_a_member_after_setup(self):
		with (
			session_as(SESSION_USER, MEMBER),
			patch.object(frappe, "is_setup_complete", return_value=True),
			self.assertRaises(frappe.PermissionError),
		):
			setup_wizard.setup_complete({"country": "India"})

	def test_load_messages_rejects_a_member(self):
		with (
			session_as(SESSION_USER, MEMBER),
			patch.object(setup_wizard, "set_default_language") as set_default_language,
			self.assertRaises(frappe.PermissionError),
		):
			setup_wizard.load_messages("Deutsch")
		set_default_language.assert_not_called()

	def test_load_user_details_rejects_a_member(self):
		with session_as(SESSION_USER, MEMBER), self.assertRaises(frappe.PermissionError):
			setup_wizard.load_user_details()

	def test_load_user_details_allows_a_system_manager(self):
		with session_as(SESSION_USER, SYSTEM_MANAGER):
			self.assertEqual(set(setup_wizard.load_user_details()), {"full_name", "email"})

	def test_setup_complete_rejects_a_member(self):
		with session_as(SESSION_USER, MEMBER), setup_pending() as process:
			with self.assertRaises(frappe.PermissionError):
				setup_wizard.setup_complete({"country": "India"})
		process.assert_not_called()

	def test_setup_complete_allows_a_system_manager(self):
		with session_as(SESSION_USER, SYSTEM_MANAGER), setup_pending() as process:
			self.assertEqual(setup_wizard.setup_complete({"country": "India"}), {"status": "ok"})
		process.assert_called_once()

	def test_setup_complete_allows_administrator(self):
		with session_as("Administrator", []), setup_pending() as process:
			self.assertEqual(setup_wizard.setup_complete({"country": "India"}), {"status": "ok"})
		process.assert_called_once()

	def test_initialize_rejects_a_member(self):
		with session_as(SESSION_USER, MEMBER), settings_pending() as (settings, create_or_update_user):
			with self.assertRaises(frappe.PermissionError):
				setup_wizard.initialize_system_settings_and_user({"country": "India"}, {})
		settings.save.assert_not_called()
		create_or_update_user.assert_not_called()

	def test_initialize_allows_a_system_manager(self):
		with (
			session_as(SESSION_USER, SYSTEM_MANAGER),
			settings_pending() as (settings, create_or_update_user),
		):
			setup_wizard.initialize_system_settings_and_user({"country": "India"}, {})
		settings.save.assert_called_once()
		create_or_update_user.assert_called_once()

	def test_initialize_allows_administrator(self):
		with session_as("Administrator", []), settings_pending() as (settings, create_or_update_user):
			setup_wizard.initialize_system_settings_and_user({"country": "India"}, {})
		settings.save.assert_called_once()
		create_or_update_user.assert_called_once()
