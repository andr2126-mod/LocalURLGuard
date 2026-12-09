"""Russian wording for model explanations shown in the desktop UI."""
from __future__ import annotations

import re


_DIRECT = {
    "uses unencrypted http://": "используется незашифрованный http://",
    "uses https:// (or no scheme given)": "используется https:// (или схема не указана)",
    "has a 'www.' prefix": "есть префикс «www.»",
    "no 'www.' prefix": "нет префикса «www.»",
    "bare landing page (no path)": "главная страница без пути",
    "points to a specific page": "ведёт на конкретную страницу",
    "contains 'user@' before the host (hides the real site)": "содержит user@ перед хостом (скрывает настоящий сайт)",
    "no user@ part": "часть user@ отсутствует",
    "an '@' in the URL": "в URL есть символ «@»",
    "no '@' in the URL": "в URL нет символа «@»",
    "explicit port number": "явно указан номер порта",
    "no explicit port": "явный порт не указан",
    "unusual port number": "используется необычный порт",
    "standard port": "используется стандартный порт",
    "no path": "путь отсутствует",
    "no query string": "строка запроса отсутствует",
    "no path levels": "нет уровней пути",
    "no path segments": "нет сегментов пути",
    "'//' inside the path (redirect trick)": "«//» внутри пути (приём перенаправления)",
    "no '//' in the path": "в пути нет «//»",
    "another URL or 'www.' is embedded in the path/query": "в пути или параметрах встроен другой URL или «www.»",
    "no embedded URL": "вложенный URL не обнаружен",
    "has a redirect parameter (url=, next=, ...)": "содержит параметр перенаправления (url=, next=, ...)",
    "no redirect parameter": "параметр перенаправления не обнаружен",
    "server-script page (.php/.asp/.jsp)": "страница серверного скрипта (.php/.asp/.jsp)",
    "not a .php/.asp page": "это не страница .php/.asp",
    "static .html page": "статическая HTML-страница",
    "not a static .html page": "это не статическая HTML-страница",
    "links to a downloadable executable/archive": "ведёт на исполняемый файл или архив",
    "not an executable download": "это не загрузка исполняемого файла",
    "WordPress directory in the path (often a hacked site)": "в пути каталог WordPress (часто взломанный сайт)",
    "no WordPress directory in path": "в пути нет каталога WordPress",
    "only ASCII characters": "используются только ASCII-символы",
    "no percent-encoding": "процентное кодирование не используется",
    "no subdomain": "нет поддомена",
    "raw IP address instead of a domain name": "используется IP-адрес вместо доменного имени",
    "no domain name (raw IP address)": "нет доменного имени (только IP-адрес)",
    "uses a domain name": "используется доменное имя",
    "raw IPv6 address": "используется IPv6-адрес",
    "not an IPv6 address": "это не IPv6-адрес",
    "punycode hostname (possible look-alike characters)": "хост использует Punycode (возможна подмена символов)",
    "no punycode": "Punycode не используется",
    "hostname contains invalid characters": "имя хоста содержит недопустимые символы",
    "valid hostname characters": "символы хоста корректны",
    "digits in the subdomain": "в поддомене есть цифры",
    "no digits in the subdomain": "в поддомене нет цифр",
    "hyphen in the subdomain": "в поддомене есть дефис",
    "no hyphen in the subdomain": "в поддомене нет дефиса",
    "government/education domain ending": "государственная или образовательная доменная зона",
    "not a government/education domain": "это не государственный и не образовательный домен",
    "hosted as a subdomain of a free hosting platform": "поддомен бесплатной хостинг-платформы",
    "not on a free-subdomain platform": "это не поддомен бесплатной платформы",
    "on a user-content platform (sites/forms/file sharing)": "площадка с пользовательским содержимым",
    "not on a user-content platform": "это не площадка с пользовательским содержимым",
    "URL shortener hides the real destination": "сокращатель URL скрывает настоящий адрес",
    "not a URL shortener": "это не сокращатель URL",
    "domain is a well-known brand's own domain": "собственный домен известного бренда",
    "not a major brand's own domain": "это не домен крупного бренда",
    "brand name embedded in an unrelated domain": "название бренда встроено в чужой домен",
    "no brand embedded in the domain": "в домене нет названия бренда",
    "well-known brand name in the subdomain (impersonation pattern)": "известный бренд указан в поддомене (признак имитации)",
    "no brand name in the subdomain": "в поддомене нет названия бренда",
    "well-known brand name in the path": "известный бренд указан в пути",
    "no brand name in the path": "в пути нет названия бренда",
    "look-alike spelling of a well-known brand": "имя похоже на известный бренд из-за опечатки",
    "not a brand look-alike": "имя не похоже на бренд",
}

# "<count> <thing>" phrases; the wording avoids Russian plural agreement.
_COUNTED = {
    "dot": "точек", "hyphen": "дефисов", "underscore": "знаков подчёркивания", "slash": "косых черт",
    "'?'": "символов «?»", "'='": "символов «=»", "'&'": "символов «&»", "';'": "символов «;»",
    "'~'": "символов «~»", "'%'": "символов «%»", "'+'": "символов «+»", "'#'": "символов «#»",
    "comma": "запятых", "'!'": "символов «!»", "'*'": "символов «*»", "'$'": "символов «$»",
    "query parameter": "параметров запроса", "path level": "уровней пути",
    "percent-encoded character": "символов в процентной кодировке",
    "non-ASCII character": "не-ASCII символов", "subdomain level": "уровней поддомена",
    "hyphen in the hostname": "дефисов в имени хоста", "digit in the hostname": "цифр в имени хоста",
    "digit in the domain name": "цифр в доменном имени", "hyphen in the domain name": "дефисов в доменном имени",
    "login/payment word in the hostname": "слов о входе или оплате в имени хоста",
    "login/payment word in the path": "слов о входе или оплате в пути",
}
_PLURALS = {
    "dots": "dot", "hyphens": "hyphen", "underscores": "underscore", "slashes": "slash", "commas": "comma",
    "query parameters": "query parameter", "path levels": "path level",
    "percent-encoded characters": "percent-encoded character", "non-ASCII characters": "non-ASCII character",
    "subdomain levels": "subdomain level", "hyphens in the hostname": "hyphen in the hostname",
    "digits in the hostname": "digit in the hostname", "digits in the domain name": "digit in the domain name",
    "hyphens in the domain name": "hyphen in the domain name",
    "login/payment words in the hostname": "login/payment word in the hostname",
    "login/payment words in the path": "login/payment word in the path",
}

_PATTERNS = (
    (r"(\d+)% of characters are digits", "доля цифр — {0}%"),
    (r"(\d+)% of characters are letters", "доля букв — {0}%"),
    (r"(\d+)% of characters are symbols", "доля знаков — {0}%"),
    (r"(\d+)% of characters are upper-case", "доля заглавных букв — {0}%"),
    (r"(\d+)% of the path is digits", "доля цифр в пути — {0}%"),
    (r"(\d+)% of the hostname is digits", "доля цифр в имени хоста — {0}%"),
    (r"URL is (\d+) characters? long", "длина URL — {0}"),
    (r"hostname is (\d+) characters? long", "длина имени хоста — {0}"),
    (r"path is (\d+) characters? long", "длина пути — {0}"),
    (r"subdomain is (\d+) characters? long", "длина поддомена — {0}"),
    (r"domain name is (\d+) characters? long", "длина доменного имени — {0}"),
    (r"domain ending is (\d+) characters? long", "длина доменной зоны — {0}"),
    (r"query string of (\d+) characters?", "длина строки запроса — {0}"),
    (r"longest path segment is (\d+) characters?", "самый длинный сегмент пути — {0}"),
    (r"longest hostname part is (\d+) characters?", "самая длинная часть имени хоста — {0}"),
    (r"URL randomness ([\d.]+) bits/char", "случайность URL — {0} бит/символ"),
    (r"hostname randomness ([\d.]+) bits/char", "случайность имени хоста — {0} бит/символ"),
    (r"path randomness ([\d.]+) bits/char", "случайность пути — {0} бит/символ"),
    (r"domain-name randomness ([\d.]+) bits/char", "случайность доменного имени — {0} бит/символ"),
    (r"hostname has (\d+) parts", "частей в имени хоста — {0}"),
    (r"hostname has (\d+) word parts", "слов в имени хоста — {0}"),
    (r"public suffix has (\d+) part\(s\)", "частей в доменной зоне — {0}"),
    (r"domain name is (\d+)% vowels", "доля гласных в доменном имени — {0}%"),
    (r"domain name is (\d+)% vowels \(unpronounceable\)", "доля гласных в доменном имени — {0}% (нечитаемое)"),
    (r"up to (\d+) consonants in a row in the domain name", "согласных подряд в доменном имени — {0}"),
    (r"up to (\d+) digits in a row in the domain name", "цифр подряд в доменном имени — {0}"),
    (r"domain name switches between letters and digits (\d+) times", "чередований букв и цифр в домене — {0}"),
    (r"(\d+) '@' signs in the URL", "символов «@» в URL — {0}"),
    (r"domain ending '([^']+)' \((.+?) of training URLs with it were phishing\)",
     "доменная зона {0} ({1} обучающих URL с ней были фишинговыми)"),
)


def _translate_body(body: str) -> str:
    if body in _DIRECT:
        return _DIRECT[body]
    for pattern, template in _PATTERNS:
        match = re.fullmatch(pattern, body)
        if match:
            return template.format(*match.groups())
    match = re.fullmatch(r"(\d+|a|an|no) (.+)", body)
    if match:
        count, thing = match.groups()
        thing = _PLURALS.get(thing, thing.replace("' characters", "'"))
        if thing in _COUNTED:
            number = {"a": "1", "an": "1", "no": "0"}.get(count, count)
            return f"{_COUNTED[thing]}: {number}"
    return body


def localize_reason(reason: str) -> str:
    """Translate a FraudURL reason while preserving technical tokens."""
    for marker, translation in ((" (raises risk)", "повышает риск"), (" (lowers risk)", "снижает риск")):
        body, separator, _ = reason.partition(marker)
        if separator:
            return f"{_translate_body(body)} ({translation})"
    return _translate_body(reason)
