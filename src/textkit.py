def normalize(s):
    return ' '.join(s.split())


def title_case(s):
    return normalize(s).title()


def slug(s):
    return '-'.join(normalize(s).lower().split())
