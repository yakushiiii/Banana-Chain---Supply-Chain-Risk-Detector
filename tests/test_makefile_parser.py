from app.services.makefile_parser import clean_lines

def test_trailing_backslash_keeps_last_line():
    assert clean_lines("CC = gcc\nLIBS = -lssl \\")[-1][0] == 2
    assert "-lssl" in clean_lines("CC = gcc\nLIBS = -lssl \\")[-1][1]