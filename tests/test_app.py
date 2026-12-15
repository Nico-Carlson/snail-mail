import os
import re
import sqlite3
import tempfile
import time
import unittest

import app as website


class SignupTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_name = website.DB_NAME
        website.DB_NAME = os.path.join(self.temp_dir.name, 'test.db')
        website.init_db()
        website.submission_attempts.clear()
        website.used_form_tokens.clear()
        self.client = website.app.test_client()

    def tearDown(self):
        website.DB_NAME = self.original_db_name
        self.temp_dir.cleanup()

    def _token(self, issued_at=None):
        return website.form_token_serializer.dumps({
            'issued_at': issued_at or int(time.time()) - website.FORM_MIN_AGE - 1,
            'nonce': os.urandom(16).hex(),
        })

    def _submission(self, token=None, **overrides):
        data = {
            'first_name': 'Cait',
            'last_name': 'Carlson',
            'contact': 'cait@example.com',
            'address': '123 Main Street',
            'form_token': token or self._token(),
        }
        data.update(overrides)
        return self.client.post(
            '/',
            data=data,
            headers={'X-Requested-With': 'XMLHttpRequest'},
        )

    def _subscriber_count(self):
        with sqlite3.connect(website.DB_NAME) as connection:
            return connection.execute('SELECT COUNT(*) FROM subscribers').fetchone()[0]

    def test_signup_page_includes_signed_form_token(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        token = re.search(rb'name="form_token" value="([^"]+)"', response.data).group(1).decode()
        payload = website.form_token_serializer.loads(token)
        self.assertIn('nonce', payload)

    def test_valid_signup_is_saved_and_form_token_cannot_be_replayed(self):
        token = self._token()

        response = self._submission(token)
        replay = self._submission(token)

        self.assertEqual(response.status_code, 204)
        self.assertEqual(replay.status_code, 400)
        self.assertEqual(self._subscriber_count(), 1)

    def test_rejects_missing_token_honeypot_and_invalid_fields(self):
        self.assertEqual(self._submission(form_token='').status_code, 400)
        self.assertEqual(self._submission(site_url_99='filled').status_code, 204)
        self.assertEqual(self._submission(address='x' * 1001).status_code, 400)
        self.assertEqual(self._subscriber_count(), 0)

    def test_rejects_submissions_that_arrive_too_quickly(self):
        token = self._token(int(time.time()))

        response = self._submission(token)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self._subscriber_count(), 0)

    def test_limits_accepted_submissions_per_client(self):
        for _ in range(website.SUBMISSION_LIMIT):
            self.assertEqual(self._submission().status_code, 204)

        self.assertEqual(self._submission().status_code, 429)
        self.assertEqual(self._subscriber_count(), website.SUBMISSION_LIMIT)


if __name__ == '__main__':
    unittest.main()
