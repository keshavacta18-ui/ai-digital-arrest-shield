# Fraud Shield (web)

Checks SMS, WhatsApp, email, links and call words for fraud signs. Flask + HTML/CSS/JS + optional Gemini.

## Run locally
    python -m venv .venv && . .venv/bin/activate
    pip install -r requirements.txt pytest
    export GEMINI_API_KEY=your-key      # optional; without it the built-in rules are used
    python app.py                       # http://127.0.0.1:8080
    pytest -q
`.env.example` lists the variables. The app reads real environment variables; it does not load .env files.

## Deploy to Cloud Run
Store the key in Secret Manager, never in code or the Dockerfile.

    gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com secretmanager.googleapis.com
    read -rs KEY && printf %s "$KEY" | gcloud secrets create gemini-key --data-file=- ; unset KEY
    NUM=$(gcloud projects describe "$(gcloud config get-value project)" --format='value(projectNumber)')
    gcloud secrets add-iam-policy-binding gemini-key \
      --member="serviceAccount:$NUM-compute@developer.gserviceaccount.com" --role=roles/secretmanager.secretAccessor
    gcloud run deploy fraud-shield --source . --region asia-south1 --allow-unauthenticated \
      --set-secrets GEMINI_API_KEY=gemini-key:latest --max-instances 3

## Design choices
- Links are inspected as text and never opened.
- AI can raise the score, never lower it. Reassuring AI lines are removed.
- Recognised long numbers, PAN, email names and codes are masked before text goes to Gemini. Masking is not perfect.
- History is kept in the user's browser only. The server stores no messages.

## Limits
- Rules are English-first keyword patterns; they will miss scams and raise some false alarms.
- The list of official domains is short. Verify and extend it before launch.
- The rate limit is per instance. A public service needs stronger abuse and cost controls.
- Check Google's data-use terms for your Gemini plan, and get legal advice on call listening and personal data.
- The self-answering phone screener is a separate project (call-screener).
