"""e35f867f, a87ef758 (2026-12-18): Pass-1 put card / phone markers into Adobe Animate XFL shape coordinates."""
from __future__ import annotations

from repo_sanitizer.buildsafe import in_unity_id_context, in_xfl_vector_data

XFL = ('<DOMSymbolItem xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" name="Shape 1">\n'
       '  <timeline><DOMTimeline name="Shape 1"><layers><DOMLayer><frames><DOMFrame><elements><DOMShape>\n'
       '    <edges><Edge fillStyle1="1" edges="!4111 1111 1111 1111|89991234567!600 400[620 410 640 420"/></edges>\n'
       '    <Edge cubics="!79991234567 0(;1 2,3 4,5 6q7 8Q9 10);"/>\n'
       '  </DOMShape><DOMStaticText><textRuns><DOMTextRun><characters>call 89991234567</characters></DOMTextRun>\n'
       '</textRuns></DOMStaticText></elements></DOMFrame></frames></DOMLayer></layers></DOMTimeline></timeline></DOMSymbolItem>\n')


def test_shape_coordinates_are_not_cards_or_phones():
    for doc in (XFL, XFL.encode()):
        sub = (lambda x: x.encode()) if isinstance(doc, bytes) else (lambda x: x)
        assert in_xfl_vector_data(doc, doc.index(sub("4111 1111"))) and in_unity_id_context(doc, doc.index(sub("4111 1111")))
        assert in_unity_id_context(doc, doc.index(sub("89991234567")))                       # the first one: inside edges
        assert in_unity_id_context(doc, doc.index(sub("79991234567")))                       # cubics
        txt = doc.index(sub("call ")) + 5
        assert not in_xfl_vector_data(doc, txt) and not in_unity_id_context(doc, txt), "text content is still scrubbed"


def test_the_same_attribute_outside_an_xfl_document_is_not_vector_data():
    html = '<div data-x="1"><svg><path edges="!4111 1111 1111 1111"/></svg></div>\n'
    assert not in_xfl_vector_data(html, html.index("4111"))
    xml = '<?xml version="1.0" encoding="UTF-8"?>\n<DOMDocument xmlns="x"><Edge edges="!4111 1111 1111 1111"/></DOMDocument>'
    assert in_xfl_vector_data(xml, xml.index("4111"))


def test_frame_script_and_other_attributes_in_an_xfl_document_are_still_scrubbed():
    """Review: a bare `edges="` suffix also matched `selectededges="…"` and ActionScript inside the document."""
    doc = ('<DOMDocument xmlns="x"><Foo selectededges="89991234567"/>\n'
           '<script><![CDATA[var edges="89991234567"; var cubics="4111 1111 1111 1111";]]></script>\n'
           '<Edge fillStyle1="1" strokeStyle="2" edges="!4111 1111 1111 1111|89991234567"/> <Edge name="79991234567"/>'
           '</DOMDocument>')
    for d in (doc, doc.encode()):
        sub = (lambda x: x.encode()) if isinstance(d, bytes) else (lambda x: x)
        assert not in_xfl_vector_data(d, d.index(sub("89991234567")))                   # selectededges
        assert not in_xfl_vector_data(d, d.index(sub('var edges="')) + 11)               # ActionScript
        assert not in_xfl_vector_data(d, d.index(sub("4111")))                           # cubics in the script
        e = d.index(sub('edges="!4111')) + 8
        assert in_xfl_vector_data(d, e) and in_xfl_vector_data(d, d.index(sub("|89991234567")) + 1)
        assert not in_xfl_vector_data(d, d.index(sub("79991234567"))), "another attribute of an Edge"


def test_a_long_edges_value_is_guarded_past_the_window_and_the_head_may_have_a_comment():
    from repo_sanitizer import buildsafe
    body = "!1 2|3 4" * 200_000
    doc = '\n<!-- generated -->\n<DOMSymbolItem><Edge edges="' + body + '|89991234567"/></DOMSymbolItem>'
    first = doc.index("!1 2") + 1
    buildsafe._xfl_memo[0] = None
    assert in_xfl_vector_data(doc, first)
    assert in_xfl_vector_data(doc, doc.index("89991234567")), "the memo carries the verdict along the value"
    buildsafe._xfl_memo[0] = None
    assert in_xfl_vector_data(doc, doc.index("89991234567")) is False, "cold, beyond the window: masked, the safe side"


def test_review2_comment_header_is_linear_memo_is_per_object_and_an_unclosed_value_is_not_data():
    import time
    from repo_sanitizer import buildsafe
    head = '<?xml version="1.0" encoding="utf-8"?>\n' + "<!-- Licensed under the Apache License 2.0 -->\n" * 40
    doc = head + "<resources><x>89991234567</x></resources>"
    t = time.time()
    assert not in_unity_id_context(doc, doc.index("89991234567"))
    assert time.time() - t < 0.5, "the comment run must not backtrack"
    assert in_xfl_vector_data("\n<!-- a -->\n<!-- b -->\n<DOMSymbolItem><Edge edges=\"!1 2|89991234567\"/></DOMSymbolItem>", 54)
    a = b'<DOMSymbolItem><Edge edges="!1 2|3 4|5 6|7 8|9 0"/>' + b"x" * 40
    other = b'<DOMSymbolItem><characters>t 89991234567</characters>' + b"x" * (len(a) - 53)
    assert in_xfl_vector_data(a, a.index(b"3 4"))
    assert not in_xfl_vector_data(other, other.index(b"89991234567")), "a warm memo of another blob says nothing"
    buildsafe._xfl_memo[0] = None
    bad = '<DOMDocument><Edge edges="!1 2|3 4/>\n<x>89991234567</x> <y>4111 1111 1111 1111</y>'
    assert not in_xfl_vector_data(bad, bad.index("89991234567")) and not in_xfl_vector_data(bad, bad.index("4111"))


def test_no_quote_in_the_window_is_memoised_too():
    import time
    doc = '<DOMSymbolItem><Edge edges="' + "!a b|c d" * 150_000 + "8999 1234 " * 20_000 + '"/></DOMSymbolItem>'
    p0 = doc.index("8999")
    t = time.time()
    hits = [in_xfl_vector_data(doc, p0 + 10 * i) for i in range(20_000)]
    assert not any(hits) and time.time() - t < 2, "beyond the window: masked (safe side), and linear"
