"""Configure the published GitHub repository link without accepting arbitrary HTML."""
from pathlib import Path
import re
import sys

if len(sys.argv)!=2 or not re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?',sys.argv[1]):
    raise SystemExit('Usage: python configure_site.py https://github.com/OWNER/REPO')
path=Path(__file__).resolve().parent/'docs/index.html'
text=path.read_text(encoding='utf-8')
url=sys.argv[1].rstrip('/')
text=re.sub(r'<!-- REPO_LINK -->(?:<p><a class="primary"[^>]*>GitHub repository</a></p>)?',f'<!-- REPO_LINK --><p><a class="primary" href="{url}">GitHub repository</a></p>',text)
text=text.replace('The public repository has not been configured for this preview.','View installation instructions, releases and source on GitHub.')
path.write_text(text,encoding='utf-8')
