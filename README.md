# CaseVault (prototype)

Secure case-management and evidence-sharing platform (synthetic data only).

## Setup
python -m venv .venv  (then activate it)
pip install -r requirements-dev.txt
copy .env.example to .env and set DJANGO_SECRET_KEY
python manage.py makemigrations accounts cases
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
pytest
