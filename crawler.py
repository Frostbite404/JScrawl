"""
jscrawl — Core Crawler Engine
Crawls web applications and downloads all JavaScript files.
"""

import os
import re
import time
import urllib.robotparser
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urljoin

import requests
from bs4 import BeautifulSoup
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.table import Table
from rich.panel import Panel

from utils import (
    normalize_url,
    is_same_domain,
    get_domain,
    sanitize_filename,
    is_js_url,
    format_size,
)

console = Console()


class JSCrawler:
    """
    Crawls a web application and downloads all JavaScript files.
    Supports cookie-based authentication and configurable crawl depth.
    """

    def __init__(
        self,
        target_url,
        depth=2,
        output_dir=None,
        cookies=None,
        headers=None,
        delay=0.5,
        ignore_robots=False,
        save_inline=True,
        verbose=False,
        verify_ssl=True,
        max_workers=5,
    ):
        self.target_url = normalize_url(target_url)
        self.target_domain = get_domain(self.target_url)
        self.depth = depth
        self.delay = delay
        self.ignore_robots = ignore_robots
        self.save_inline = save_inline
        self.verbose = verbose
        self.verify_ssl = verify_ssl
        self.max_workers = max(1, max_workers)

        # Output directory
        if output_dir:
            self.output_dir = output_dir
        else:
            self.output_dir = os.path.join("js_output", self.target_domain)

        os.makedirs(self.output_dir, exist_ok=True)

        # Session setup
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": (
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                ),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "keep-alive",
            }
        )

        # Apply cookies
        if cookies and isinstance(cookies, dict):
            self.session.cookies.update(cookies)

        # Apply custom headers
        if headers and isinstance(headers, dict):
            self.session.headers.update(headers)

        # Tracking
        self.visited_pages = set()
        self.discovered_js = {}  # url -> local_path
        self.inline_scripts = []  # list of (page_url, index, content)
        self.failed_downloads = []
        self.pages_crawled = 0
        self.total_js_size = 0
        self.robots_skipped = []
        self._load_robots()

    def _log(self, msg, style="dim"):
        """Print verbose log message."""
        if self.verbose:
            console.print(f"  [dim]▸[/dim] [{style}]{msg}[/{style}]")

    def _load_robots(self):
        """Read the target's robots.txt once, using the same session and cookies."""
        self.robots = None
        if self.ignore_robots:
            return
        parsed = urlparse(self.target_url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        try:
            resp = self.session.get(robots_url, timeout=10, verify=self.verify_ssl)
            if resp.status_code == 200 and "html" not in resp.headers.get("content-type", ""):
                rp = urllib.robotparser.RobotFileParser()
                rp.parse(resp.text.splitlines())
                self.robots = rp
                self._log(f"Loaded robots.txt from {robots_url}", style="blue")
        except requests.exceptions.RequestException:
            pass

    def allowed_by_robots(self, url):
        """True if robots.txt permits fetching this URL (or robots is ignored/absent)."""
        if self.robots is None:
            return True
        ua = self.session.headers.get("User-Agent", "*")
        return self.robots.can_fetch(ua, url)

    def _fetch_page(self, url):
        """Fetch a page and return the response, or None on failure."""
        if not self.allowed_by_robots(url):
            self._log(f"Skipped by robots.txt: {url}", style="yellow")
            self.robots_skipped.append(url)
            return None
        try:
            resp = self.session.get(url, timeout=15, allow_redirects=True, verify=self.verify_ssl)
            resp.raise_for_status()
            return resp
        except requests.exceptions.RequestException as e:
            self._log(f"Failed to fetch {url}: {e}", style="red")
            return None

    def extract_js_sources(self, html, base_url):
        """
        Parse HTML and extract all JavaScript references:
        - <script src="..."> external files
        - <script>...</script> inline blocks
        - JS loaded via dynamic patterns in HTML/JS
        """
        soup = BeautifulSoup(html, "html.parser")
        js_urls = set()
        inline_scripts = []

        # 1. External <script src="..."> tags
        for tag in soup.find_all("script"):
            src = tag.get("src")
            if src:
                full_url = normalize_url(src, base_url)
                if full_url:
                    js_urls.add(full_url)
            elif tag.string and tag.string.strip() and self.save_inline:
                # Inline script
                content = tag.string.strip()
                if len(content) > 20:  # Skip trivial inline scripts
                    inline_scripts.append(content)

        # 2. JS files in link preload/modulepreload
        for tag in soup.find_all("link"):
            rel = tag.get("rel", [])
            if isinstance(rel, list):
                rel = " ".join(rel)
            href = tag.get("href", "")
            if ("preload" in rel or "modulepreload" in rel) and is_js_url(href):
                full_url = normalize_url(href, base_url)
                if full_url:
                    js_urls.add(full_url)

        # 3. Regex patterns for dynamically loaded JS in HTML source
        dynamic_patterns = [
            r'["\']([^"\']*?\.js(?:\?[^"\']*)?)["\']',  # Any quoted .js URL
            r'src\s*[=:]\s*["\']([^"\']+\.js[^"\']*)["\']',  # src= or src:
            r'import\s+.*?from\s+["\']([^"\']+\.js)["\']',  # ES module imports
            r'import\(["\']([^"\']+\.js)["\']',  # Dynamic imports
            r'require\(["\']([^"\']+\.js)["\']',  # CommonJS require
        ]

        for pattern in dynamic_patterns:
            for match in re.finditer(pattern, html):
                url = match.group(1)
                if url and not url.startswith("data:") and not url.startswith("blob:"):
                    full_url = normalize_url(url, base_url)
                    if full_url and is_js_url(full_url):
                        js_urls.add(full_url)

        # 4. Source map references (for downloading .map files too)
        sourcemap_pattern = r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)'
        for match in re.finditer(sourcemap_pattern, html):
            map_url = match.group(1)
            if not map_url.startswith("data:"):
                full_url = normalize_url(map_url, base_url)
                if full_url:
                    js_urls.add(full_url)

        return js_urls, inline_scripts

    def extract_page_links(self, html, base_url):
        """Extract all links from a page for further crawling."""
        soup = BeautifulSoup(html, "html.parser")
        links = set()

        for tag in soup.find_all("a", href=True):
            href = tag["href"]
            # Skip non-HTTP links
            if href.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
                continue
            full_url = normalize_url(href, base_url)
            if full_url and is_same_domain(full_url, self.target_domain):
                links.add(full_url)

        return links

    def download_js(self, url):
        """Download a JS file and save it locally. Returns the file size or 0 on failure."""
        if url in self.discovered_js:
            return 0  # Already downloaded
        if not self.allowed_by_robots(url):
            self.robots_skipped.append(url)
            return 0

        try:
            resp = self.session.get(url, timeout=15, allow_redirects=True, verify=self.verify_ssl)
            resp.raise_for_status()

            # Determine save path
            parsed = urlparse(url)
            rel_path = sanitize_filename(url)
            if not rel_path.endswith((".js", ".mjs", ".map")):
                rel_path += ".js"

            save_path = os.path.join(self.output_dir, rel_path)
            os.makedirs(os.path.dirname(save_path), exist_ok=True)

            # Handle duplicate filenames
            if os.path.exists(save_path):
                base, ext = os.path.splitext(save_path)
                counter = 1
                while os.path.exists(save_path):
                    save_path = f"{base}_{counter}{ext}"
                    counter += 1

            with open(save_path, "w", encoding="utf-8", errors="replace") as f:
                f.write(resp.text)

            file_size = len(resp.content)
            self.discovered_js[url] = save_path
            self.total_js_size += file_size
            self._log(f"Downloaded: {rel_path} ({format_size(file_size)})", style="green")
            return file_size

        except requests.exceptions.RequestException as e:
            self._log(f"Failed to download {url}: {e}", style="red")
            self.failed_downloads.append((url, str(e)))
            return 0

    def save_inline_script(self, content, page_url, index):
        """Save an inline script block to a file."""
        parsed = urlparse(page_url)
        page_path = parsed.path.strip("/").replace("/", "_") or "index"
        filename = f"inline_{page_path}_{index}.js"
        save_path = os.path.join(self.output_dir, "_inline", filename)
        os.makedirs(os.path.dirname(save_path), exist_ok=True)

        with open(save_path, "w", encoding="utf-8") as f:
            f.write(f"// Source page: {page_url}\n")
            f.write(f"// Inline script #{index}\n\n")
            f.write(content)

        self.inline_scripts.append((page_url, index, save_path))
        self._log(f"Saved inline script from {page_url} (#{index})", style="blue")
        return save_path

    def crawl(self):
        """
        BFS crawl from the target URL up to the specified depth.
        Discovers and downloads all JS files along the way.
        """
        console.print(
            Panel(
                f"[bold]Target:[/bold] {self.target_url}\n"
                f"[bold]Domain:[/bold] {self.target_domain}\n"
                f"[bold]Depth:[/bold]  {self.depth}\n"
                f"[bold]Output:[/bold] {os.path.abspath(self.output_dir)}",
                title="[bold cyan]🕷  Crawl Configuration[/bold cyan]",
                border_style="cyan",
            )
        )
        console.print()

        # BFS queue: (url, current_depth)
        queue = deque([(self.target_url, 0)])
        self.visited_pages.add(self.target_url)
        all_js_urls = set()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=30),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            crawl_task = progress.add_task(
                "[cyan]Crawling pages...", total=None
            )

            while queue:
                url, current_depth = queue.popleft()

                progress.update(
                    crawl_task,
                    description=f"[cyan]Crawling: [white]{url[:80]}{'...' if len(url) > 80 else ''}",
                )

                # Fetch the page
                resp = self._fetch_page(url)
                if resp is None:
                    continue

                self.pages_crawled += 1
                content_type = resp.headers.get("content-type", "")

                # If it's a JS file directly, queue it for download
                if "javascript" in content_type or is_js_url(url):
                    all_js_urls.add(url)
                    continue

                # Only parse HTML pages
                if "html" not in content_type:
                    continue

                html = resp.text

                # Extract JS references
                js_urls, inline_scripts = self.extract_js_sources(html, url)
                all_js_urls.update(js_urls)

                # Save inline scripts
                if self.save_inline:
                    for idx, script_content in enumerate(inline_scripts):
                        self.save_inline_script(script_content, url, idx)

                # Extract links for further crawling
                if current_depth < self.depth:
                    links = self.extract_page_links(html, url)
                    for link in links:
                        if link not in self.visited_pages:
                            self.visited_pages.add(link)
                            queue.append((link, current_depth + 1))

                # Rate limiting
                if self.delay > 0:
                    time.sleep(self.delay)

            progress.update(crawl_task, description="[green]✓ Crawling complete")

        # Phase 2: Download all discovered JS files (parallel)
        console.print()

        if all_js_urls:
            console.print(
                f"[bold yellow]📦 Downloading {len(all_js_urls)} JavaScript files "
                f"({self.max_workers} threads)...[/bold yellow]\n"
            )

            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(bar_width=30),
                TaskProgressColumn(),
                console=console,
            ) as progress:
                dl_task = progress.add_task(
                    "[yellow]Downloading JS files...", total=len(all_js_urls)
                )

                with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                    futures = {executor.submit(self.download_js, url): url for url in all_js_urls}
                    for future in as_completed(futures):
                        url = futures[future]
                        short_url = url[:70] + "..." if len(url) > 70 else url
                        progress.update(
                            dl_task,
                            description=f"[yellow]↓ [white]{short_url}",
                        )
                        progress.advance(dl_task)

                progress.update(dl_task, description="[green]✓ Downloads complete")

        console.print()
        self._print_summary()

        return self.get_results()

    def _print_summary(self):
        """Print a summary table of the crawl results."""
        table = Table(
            title="[bold]Crawl Summary[/bold]",
            border_style="cyan",
            show_lines=True,
        )
        table.add_column("Metric", style="bold", width=30)
        table.add_column("Value", style="white", width=40)

        table.add_row("🌐 Pages Crawled", str(self.pages_crawled))
        table.add_row(
            "📜 External JS Files",
            f"[green]{len(self.discovered_js)}[/green]",
        )
        table.add_row(
            "📝 Inline Scripts",
            f"[blue]{len(self.inline_scripts)}[/blue]",
        )
        table.add_row(
            "❌ Failed Downloads",
            f"[red]{len(self.failed_downloads)}[/red]" if self.failed_downloads else "[green]0[/green]",
        )
        table.add_row("🤖 Skipped by robots.txt", str(len(self.robots_skipped)))
        table.add_row("💾 Total Size", format_size(self.total_js_size))
        table.add_row("📁 Output Directory", os.path.abspath(self.output_dir))

        console.print(table)

        # Show failed downloads if any
        if self.failed_downloads:
            console.print("\n[bold red]Failed Downloads:[/bold red]")
            for url, error in self.failed_downloads:
                console.print(f"  [red]✗[/red] {url}")
                console.print(f"    [dim]{error}[/dim]")

    def get_results(self):
        """Return a dict with all crawl results."""
        return {
            "target": self.target_url,
            "domain": self.target_domain,
            "pages_crawled": self.pages_crawled,
            "js_files": dict(self.discovered_js),
            "inline_scripts": [
                {"page": p, "index": i, "path": path}
                for p, i, path in self.inline_scripts
            ],
            "failed_downloads": [
                {"url": u, "error": e} for u, e in self.failed_downloads
            ],
            "robots_skipped": list(self.robots_skipped),
            "total_size": self.total_js_size,
            "output_dir": os.path.abspath(self.output_dir),
        }
