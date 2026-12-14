import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch


_test_database = tempfile.TemporaryDirectory()
os.environ["DATABASE_PATH"] = os.path.join(_test_database.name, "test.db")
os.environ["GOOGLE_CLOUD_API_KEY"] = ""
os.environ["GEMINI_API_KEY"] = "test-api-key"

from fastapi import HTTPException

from api import index


class GeminiFeatureTests(unittest.TestCase):
    def test_vertex_api_key_takes_precedence(self):
        with patch.dict(os.environ, {
            "GOOGLE_CLOUD_API_KEY": "vertex-test-key",
            "GEMINI_API_KEY": "developer-test-key",
        }):
            with patch.object(index.genai, "Client") as client:
                index._create_gemini_client()

        client.assert_called_once_with(vertexai=True, api_key="vertex-test-key")

    def create_user(self, email):
        with patch.object(index, "send_verification_email", side_effect=lambda recipient, name, code: code):
            signup = index.signup(index.SignupRequest(
                name="Test Student",
                personal_email=email,
                password="password123",
            ))
        verified = index.verify_email(index.VerifyEmailRequest(
            personal_email=email,
            code=signup["dev_code"],
        ))
        return f"Bearer {verified['token']}"

    def create_course(self, email, authorization, code, notes):
        course = index.add_course(index.CourseCreate(
            personal_email=email,
            code=code,
            title=f"{code} Test Course",
        ), authorization)
        numeric_course_id = int(course["id"].removeprefix("c-"))
        with index.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO slides (course_id, filename, text_preview, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (numeric_course_id, f"{code} Lecture.pdf", notes, index.utc_now().isoformat()),
            )
        return course

    def test_analysis_is_scoped_to_authenticated_student(self):
        student_email = "first@example.com"
        other_email = "second@example.com"
        student_auth = self.create_user(student_email)
        other_auth = self.create_user(other_email)
        course = self.create_course(
            student_email, student_auth, "BIO101", "STUDENT_ONLY_NOTE: cell membranes regulate transport."
        )
        self.create_course(
            other_email, other_auth, "CHEM202", "OTHER_STUDENT_SECRET: reaction kinetics."
        )
        index.submit_exam_score(index.ExamScoreSubmit(
            course_id=course["id"], score=82, title="Quiz 1"
        ), student_auth)

        captured = {}
        response_text = json.dumps({
            "summary": "Your recent result shows a good start.",
            "strengths": ["You scored 82% on Quiz 1."],
            "focus_areas": ["Review membrane transport."],
            "study_plan": [{"task": "Review your notes", "reason": "Reinforce key terms."}],
        })

        class FakeModels:
            def generate_content(self, model, contents):
                captured["model"] = model
                captured["prompt"] = contents
                return SimpleNamespace(text=response_text)

        with patch.object(index.genai, "Client", return_value=SimpleNamespace(models=FakeModels())):
            result = index.analyze_study_workspace(student_auth)

        self.assertEqual(result["summary"], "Your recent result shows a good start.")
        self.assertIn("STUDENT_ONLY_NOTE", captured["prompt"])
        self.assertIn("Quiz 1", captured["prompt"])
        self.assertNotIn("OTHER_STUDENT_SECRET", captured["prompt"])

    def test_missing_api_key_returns_clear_error_for_analysis(self):
        email = "no-key@example.com"
        authorization = self.create_user(email)
        self.create_course(email, authorization, "MATH101", "Limits and continuity.")

        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            with self.assertRaises(HTTPException) as raised:
                index.analyze_study_workspace(authorization)

        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn("API key", raised.exception.detail)

    def test_exam_fallback_identifies_missing_gemini_key(self):
        email = "fallback@example.com"
        authorization = self.create_user(email)
        course = self.create_course(email, authorization, "CS101", "Stacks use last-in, first-out ordering.")

        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            result = index.generate_mock_exam(index.MockExamRequest(
                course_id=course["id"], num_questions=2
            ), authorization)

        self.assertEqual(result["source"], "fallback")
        self.assertIn("not configured", result["warning"])
        self.assertEqual(len(result["questions"]), 2)

    def test_exam_questions_use_gemini_when_configured(self):
        email = "gemini@example.com"
        authorization = self.create_user(email)
        course = self.create_course(email, authorization, "CS102", "A queue uses first-in, first-out ordering.")
        generated = {
            "questions": [
                {
                    "id": 1,
                    "q": "Which ordering does a queue use?",
                    "options": ["FIFO", "LIFO", "Random", "Sorted"],
                    "correct": 0,
                    "insight": "The first item added is the first item removed.",
                    "citation": "Reference: CS102 Lecture.pdf",
                }
            ]
        }

        class FakeModels:
            def generate_content(self, model, contents):
                return SimpleNamespace(text=json.dumps(generated))

        with patch.object(index.genai, "Client", return_value=SimpleNamespace(models=FakeModels())):
            result = index.generate_mock_exam(index.MockExamRequest(
                course_id=course["id"], num_questions=1
            ), authorization)

        self.assertEqual(result["source"], "gemini")
        self.assertEqual(result["questions"][0]["correct"], 0)
        self.assertEqual(result["questions"][0]["options"][0], "FIFO")


if __name__ == "__main__":
    unittest.main()
