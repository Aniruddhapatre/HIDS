
.\.venv\Scripts\Activate.ps1


python dashboard/app.py


python -c "from honeypot.enhanced_honeypot import EnhancedHoneypot; h=EnhancedHoneypot(); h.start()"


python main.py --no-hids


python main.py --no-honeypot


netstat -ano | findstr :5000