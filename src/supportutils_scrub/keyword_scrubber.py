import logging
import re
from supportutils_scrub.fastsub import gsub, key, literals
from supportutils_scrub.scrubber import Scrubber, dash_forms, in_pseudonym
from supportutils_scrub.trie_re import build_trie_pattern


class KeywordScrubber(Scrubber):
    name = 'keyword'

    def __init__(self, keyword_file=None, cmd_keywords=None, mappings=None):
        self.keyword_file = keyword_file
        self.cmd_keywords = cmd_keywords or []
        # keywords match case-insensitively through a lowercased lookup
        self.keyword_dict = {key(str(k)): v for k, v in
                             (mappings or {}).get('keyword', {}).items() if str(k).strip()}
        self._counter = len(self.keyword_dict)
        self._re = None
        self.load_keywords()

    def load_keywords(self):
        if self.keyword_file:
            # an OSError ends the run: its output would hold the keywords
            with open(self.keyword_file, 'rb') as f:
                data = f.read()
            logging.info("Loading keywords from file: %s", self.keyword_file)
            utf16 = data[:2] in (b'\xff\xfe', b'\xfe\xff')
            if not utf16 and b'\0' in data:         # --keyword-file next.txz: the file name was left out
                raise OSError(f"{self.keyword_file} is not a text file")
            try:
                text = data.decode('utf-16' if utf16 else 'utf-8-sig')
            except UnicodeDecodeError:              # "ANSI" on Windows
                text = data.decode('cp1252', 'replace')
            for line in text.splitlines():
                # '# text' is a comment, '#Falke' and 'Sommer#2026' are
                # keywords. 'Raum #2' may be either, so both readings count.
                # In 'Falke# text' the comment follows a word, but not in 'C#'.
                for comment in (r'(?:^|\s)#(?=[\s#]|$)', r'(?:^|\s)#|(?<=[^\s#]{2})#+(?=\s|$)'):
                    kw = key(re.split(comment, line, maxsplit=1)[0].strip())
                    if kw and kw not in self.keyword_dict:
                        self.keyword_dict[kw] = self._next_fake()
        if self.cmd_keywords:
            for keyword in self.cmd_keywords:
                kw = key(keyword)
                if kw not in self.keyword_dict:
                    self.keyword_dict[kw] = self._next_fake()
        self._build_re()

    def _build_re(self):
        # One trie-factored regex for all keywords: a single pass over the text
        # instead of one re.sub (full scan + string rebuild) per keyword.
        self._lookup = dict(self.keyword_dict)
        for k, v in self.keyword_dict.items():
            for form in dash_forms(k):
                self._lookup.setdefault(form, v)
        trie = build_trie_pattern(self._lookup)
        self._re = re.compile(trie, re.IGNORECASE) if trie else None
        self._first = literals(self._lookup) if trie else None

    def _next_fake(self):
        # a loaded mapping may have gaps in its numbering
        used = set(self.keyword_dict.values())
        while True:
            self._counter += 1
            fake = f"keyword_{self._counter}"
            if fake not in used:
                return fake

    @property
    def mapping(self):
        return self.keyword_dict

    def scrub(self, text):
        if self._re is None:
            return text
        return gsub(
            self._re,
            lambda m: m.group(0) if in_pseudonym(m.string, *m.span()) else self._lookup[key(m.group(0))], text,
            first=self._first)

    def is_loaded(self):
        return bool(self.keyword_dict)
