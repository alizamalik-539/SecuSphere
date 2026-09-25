import unittest

from fastapi.testclient import TestClient

from lab.second_order_sqli.app import app


client = TestClient(app)


class TestSecondOrderSQLiLab(unittest.TestCase):

    def setUp(self):
        client.post("/reset")

    def test_lab_root_is_ready(self):
        response = client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["status"],
            "ready",
        )

    def test_normal_stored_value_does_not_trigger_error(self):
        stored = client.post(
            "/store",
            json={"value": "normal-value"},
        ).json()

        response = client.get(
            f"/trigger/{stored['record_id']}"
        )

        self.assertEqual(
            response.json()["status"],
            "ok",
        )

    def test_stored_quote_triggers_delayed_database_error(self):
        stored = client.post(
            "/store",
            json={"value": "VULNSCAN_SECOND_ORDER'"},
        ).json()

        store_response = stored["status"]

        trigger = client.get(
            f"/trigger/{stored['record_id']}"
        ).json()

        self.assertEqual(store_response, "stored")
        self.assertEqual(
            trigger["status"],
            "database_error",
        )


if __name__ == "__main__":
    unittest.main()
