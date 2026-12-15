Accessibility (Section 508)
===========================

This page is phone_a_friend's Accessibility Conformance Report. It follows
the layout of ITI's VPAT® 2.x, Section 508 edition, and was written by the
project itself. No third party has audited it. Every claim on the page
comes from the tests and recordings described under
`Evaluation methods`_, and where something was not tested, the page says so.

.. contents:: On this page
   :local:
   :depth: 1


Product information
-------------------

.. list-table::
   :widths: 30 70

   * - Product
     - phone_a_friend (``paf``), version 2.8.0 and later: the curses TUI,
       the ``paf`` command's subcommands, and the documentation (this
       manual on Read the Docs, ``man paf``, and the project website)
   * - Report date
     - 2026-12-15
   * - Description
     - End-to-end-encrypted chat for people who share a Linux directory.
       The TUI runs in a terminal emulator, which is the program that
       hands its text to a screen reader. paf draws text and nothing else.
   * - Contact
     - `GitHub issues <https://github.com/MartinGallagher-code/phone_a_friend/issues>`_
   * - Applicable standards
     - Revised Section 508 (36 CFR 1194, Appendix A), which incorporates
       WCAG 2.0 Level A and AA. WCAG 2.0 is applied to non-web software
       through W3C's WCAG2ICT guidance. Chapter 4 (Hardware) does not
       apply. The documentation was also checked against WCAG 2.2 AA.


Evaluation methods
------------------

**Screen reader.** Orca 46.1 ran on Ubuntu 24.04, reading GNOME Terminal
3.52 with this checkout's ``paf`` inside it, on a virtual display.
``tools/orca_session.py`` drives each scenario with real keystrokes
(xdotool) and records what Orca says. It changes only one thing: Orca's
speech-dispatcher client is replaced by one that writes each utterance to
a file, because the test machine has no sound device. Orca's own logic
decides what to say. The transcripts are under `What Orca says`_.

**No colour.** ``tests/test_a11y.py`` draws the sidebar and the menus
with no colours, as a monochrome terminal or ``NO_COLOR`` does. It checks
that the selection is still marked and in reverse video, and that unread
counts, verified keys, invites and pending invites are in the text (a
changed key is ``!``). It also checks that the terminal's cursor sits on
the selected row after Up or Down, which is the row a screen reader
reads. A refused message is replaced by a sentence that says so.

**Documentation.** axe-core 4.14 ran on every page of this manual and on
the project website, with the WCAG 2.0, 2.1 and 2.2 A and AA rules. It
found no violations. Automated rules find only part of what WCAG asks,
so this is not a full manual audit.

**Not tested.** No braille display was used. Orca was not tried with
other terminals (Konsole, xterm, which exposes no text to AT-SPI). The
TUI was not tried with other screen readers. Nobody who relies on a
screen reader has used paf for real work, and that is the test that
matters most. No other platform's screen reader was tested: paf runs on
Linux, and a user reaching a Linux host over SSH from Windows or macOS
hears that platform's screen reader read their terminal.


Using paf without sight
-----------------------

* **The sidebar.** After Up or Down, the terminal's cursor moves to the
  selected row, so a screen reader reads that row: its name, ``✓`` once
  the contact's safety number was compared, ``!`` while their key has
  changed, and ``●`` with the number of unread messages. Any other key
  puts the cursor back on the input line.
* **The row is the whole width.** A terminal row holds the sidebar and,
  to its right, the message pane, so a screen reader reads both:
  ``› bob ●1 │ 72 ─ characters``. The name comes first.
* **Messages.** When a message arrives, or the pane scrolls, every row
  that changed is read. That includes the empty rows above a short
  conversation, so the new message comes last. Orca's flat review, or
  ``paf read``, reads a conversation without the rest of the screen.
* **Menus.** The chosen line is marked ``›`` and highlighted, and
  Orca reads it as you move.
* **Prompts and errors.** Questions (``send a chat invite to carol?
  [y/N]``) and errors appear on the status line, in words, and Orca
  reads them when they change.
* **The command line is the other way in.** Every action has a ``paf``
  subcommand that prints plain lines and exits: ``paf status``, ``paf
  read --to bob``, ``paf send --to bob text``, ``paf search``, ``paf
  invites``, ``paf verify``. ``man paf`` lists them all.
* **Colour is never the only cue.** ``NO_COLOR=1`` turns the TUI's
  colours off (https://no-color.org). The selection keeps its mark, and
  reverse video stands in for its coloured bar. A classification banner keeps its colours, because
  a site's marking rules may require them, and its text names the level.


What Orca says
--------------

These are recordings from ``python tools/orca_session.py``, run again
whenever the TUI's screens change. ``says`` is what Orca speaks. ``echo``
is the characters it speaks as they are typed, joined into words. ``[n
empty rows]`` stands for rows holding only the pane's divider, which
Orca reads one by one. The shared directory holds alice (signed in),
bob, who is her contact and has sent her one message, and carol, whom
she has not met.

Up and Down in the sidebar:

.. literalinclude:: orca/sidebar.txt
   :language: none

The same keys before 2.8.0 (``--baseline``). The cursor stayed on the
input line, so Orca said nothing:

.. literalinclude:: orca/sidebar-baseline.txt
   :language: none

Opening a chat, sending, and receiving a reply:

.. literalinclude:: orca/chat.txt
   :language: none

The menu (right-click, or ``/menu``):

.. literalinclude:: orca/menu.txt
   :language: none

A mistyped command:

.. literalinclude:: orca/error.txt
   :language: none


Terms
-----

**Supports**: the functionality meets the criterion without known defects,
or meets it with an equivalent facilitation. **Partially Supports**: some
functionality does not meet the criterion. **Does Not Support**: most
functionality does not meet it. **Not Applicable**: the criterion is not
relevant to the product.

In the tables, "TUI" covers the curses TUI and the ``paf`` subcommands,
and "Docs" covers this manual, ``man paf`` and the project website.


WCAG 2.0 report
---------------

Table 1: Success Criteria, Level A
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 28 18 54

   * - Criteria
     - Conformance Level
     - Remarks and Explanations
   * - 1.1.1 Non-text Content
     - Partially Supports
     - TUI: status marks are characters (``●`` unread, ``✓`` verified,
       ``!`` key changed, ``✉`` invite, ``•`` and ``◦`` presence, ``›``
       selected). A screen reader reads them by their Unicode names, and
       the manual and the TUI's key reference say what they mean. They
       have no other text alternative. Docs: Supports. Every image has
       alternative text.
   * - 1.2.1 Audio-only and Video-only (Prerecorded)
     - Not Applicable
     - Neither has audio or video.
   * - 1.2.2 Captions (Prerecorded)
     - Not Applicable
     - No audio.
   * - 1.2.3 Audio Description or Media Alternative (Prerecorded)
     - Not Applicable
     - No video.
   * - 1.3.1 Info and Relationships
     - Partially Supports
     - TUI: a terminal exposes only text. The sidebar's sections are
       labelled in words (CHATS, GROUPS, USERS) and the selection by its
       mark, but the two panes are not separate objects to assistive
       technology. Docs: Supports.
   * - 1.3.2 Meaningful Sequence
     - Partially Supports
     - TUI: a screen reader reads a row across both panes, so the
       sidebar's entry is followed by the message pane's text on the same
       row. ``paf read`` prints a conversation alone. Docs: Supports.
   * - 1.3.3 Sensory Characteristics
     - Supports
     - Instructions name things ("a chat or group", "the input line")
       rather than only where they are or how they look.
   * - 1.4.1 Use of Color
     - Supports
     - From 2.8.0, the selection has a mark as well as its coloured bar,
       and reverse video in place of the bar when there are no colours.
       Every other state has text or a mark
       (``tests/test_a11y.py``). Docs: links in running text are
       underlined.
   * - 1.4.2 Audio Control
     - Not Applicable
     - paf plays no sound.
   * - 2.1.1 Keyboard
     - Supports
     - Everything the mouse does has a key or a command: ``/menu`` for
       right-click, Enter for double-click. Docs: code blocks and wide
       tables that scroll can be reached with Tab.
   * - 2.1.2 No Keyboard Trap
     - Supports
     - Esc leaves every menu, prompt and search. Esc on an empty input
       line asks whether to quit.
   * - 2.2.1 Timing Adjustable
     - Supports
     - There are no time limits: no idle sign-out, and no prompt that
       expires.
   * - 2.2.2 Pause, Stop, Hide
     - Partially Supports
     - New messages appear as they arrive, which a chat needs. Contacts'
       presence marks and "is typing" lines also update by themselves,
       and the TUI cannot hide them. ``paf presence off`` stops sharing
       your own presence, not seeing others'.
   * - 2.3.1 Three Flashes or Below Threshold
     - Supports
     - Nothing flashes.
   * - 2.4.1 Bypass Blocks
     - Supports
     - TUI: Not Applicable (WCAG2ICT). Docs: landmarks and headings
       (axe-core).
   * - 2.4.2 Page Titled
     - Partially Supports
     - TUI: the top row names what is open ("chat with bob"), but paf
       does not set the terminal window's title. Docs: Supports.
   * - 2.4.3 Focus Order
     - Supports
     - Up and Down move through the sidebar in order. Menus move from
       top to bottom.
   * - 2.4.4 Link Purpose (In Context)
     - Supports
     - TUI: Not Applicable. Docs: link text names its target.
   * - 3.1.1 Language of Page
     - Partially Supports
     - TUI: the text is English, and a terminal has no way to mark the
       language of its text. Docs: Supports (``lang`` on every page).
   * - 3.2.1 On Focus
     - Supports
     - Selecting an item does not open it. Enter does.
   * - 3.2.2 On Input
     - Supports
     - Typing changes nothing until Enter.
   * - 3.3.1 Error Identification
     - Supports
     - Errors are sentences on the status line, and Orca reads them
       (`What Orca says`_).
   * - 3.3.2 Labels or Instructions
     - Supports
     - The status line says what Enter and the menu do. The welcome
       screen lists every key. Prompts say what they ask and give the
       default (``[y/N]``).
   * - 4.1.1 Parsing
     - Supports
     - TUI: Not Applicable. Docs: generated HTML, checked by axe-core.
   * - 4.1.2 Name, Role, Value
     - Partially Supports
     - TUI: assistive technology gets the terminal's text and its cursor,
       which is on the selected row after Up or Down. It does not get
       roles such as list or menu. Docs: Supports.

Table 2: Success Criteria, Level AA
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 28 18 54

   * - Criteria
     - Conformance Level
     - Remarks and Explanations
   * - 1.2.4 Captions (Live)
     - Not Applicable
     - No audio.
   * - 1.2.5 Audio Description (Prerecorded)
     - Not Applicable
     - No video.
   * - 1.4.3 Contrast (Minimum)
     - Supports
     - TUI: text is in the terminal's own colours, which the user
       chooses. paf adds six ANSI colours, which the terminal's palette
       defines. Some palettes give dark blue on black poor contrast, and
       ``NO_COLOR=1`` removes paf's colours entirely. Docs: from 2.8.0
       every page passes axe-core's contrast rule.
   * - 1.4.4 Resize Text
     - Supports
     - TUI: the terminal's font size, and paf lays out again at any size
       down to 40 columns by 6 rows. Docs: browser zoom.
   * - 1.4.5 Images of Text
     - Supports
     - TUI: Not Applicable. Docs: the screenshots on the website are
       pictures of the TUI, and each has alternative text.
   * - 2.4.5 Multiple Ways
     - Supports
     - TUI: Not Applicable (WCAG2ICT). Docs: navigation, search, and the
       index.
   * - 2.4.6 Headings and Labels
     - Supports
     - Sections, menus and prompts say what they are.
   * - 2.4.7 Focus Visible
     - Supports
     - The selection has a mark, a coloured bar (reverse video without
       colours), and, after Up or Down, the terminal's cursor.
   * - 3.1.2 Language of Parts
     - Not Applicable
     - TUI: what users write is theirs. Docs: all English.
   * - 3.2.3 Consistent Navigation
     - Supports
     - The layout and keys are the same on every screen.
   * - 3.2.4 Consistent Identification
     - Supports
     - A mark means the same thing everywhere.
   * - 3.3.3 Error Suggestion
     - Supports
     - An unknown command lists the commands. A wrong passphrase says so.
   * - 3.3.4 Error Prevention (Legal, Financial, Data)
     - Supports
     - Removing a contact, leaving or deleting a group, and accepting a
       changed key each ask first (``[y/N]``). A deleted group stays
       readable for a few days. An unfriended contact can be invited
       again.


Revised Section 508 report
--------------------------

Chapter 3: Functional Performance Criteria
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 28 18 54

   * - Criteria
     - Conformance Level
     - Remarks and Explanations
   * - 302.1 Without Vision
     - Partially Supports
     - Orca reads every screen, the selection, menus, prompts and new
       messages (`What Orca says`_). It also reads the other pane's text
       on the same row, and rereads empty rows when the pane scrolls. The
       ``paf`` subcommands print plain lines. Not tested with a braille
       display or with users.
   * - 302.2 With Limited Vision
     - Supports
     - The terminal's font size and colours. The selection is marked as
       well as highlighted.
   * - 302.3 Without Perception of Color
     - Supports
     - See 1.4.1.
   * - 302.4 Without Hearing
     - Supports
     - paf makes no sound.
   * - 302.5 With Limited Hearing
     - Supports
     - paf makes no sound.
   * - 302.6 Without Speech
     - Supports
     - paf takes no speech input.
   * - 302.7 With Limited Manipulation
     - Supports
     - Everything works from the keyboard, with single keys or Ctrl and
       one letter. The mouse is optional. No action needs a held key or
       a double-click.
   * - 302.8 With Limited Reach and Strength
     - Supports
     - As 302.7. paf runs in the user's own terminal.
   * - 302.9 With Limited Language, Cognitive, and Learning Abilities
     - Partially Supports
     - The screens use short sentences, and the welcome screen lists
       every key. Comparing safety numbers is a security step that some
       users will find hard. The manual explains it.

Chapter 4: Hardware
~~~~~~~~~~~~~~~~~~~

Not Applicable: paf is software.

Chapter 5: Software
~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 28 18 54

   * - Criteria
     - Conformance Level
     - Remarks and Explanations
   * - 501.1 Scope (incorporation of WCAG 2.0 AA)
     - See WCAG 2.0 report
     -
   * - 502.2.1 User Control of Accessibility Features
     - Supports
     - paf changes no platform setting.
   * - 502.2.2 No Disruption of Accessibility Features
     - Supports
     - paf uses the terminal's normal screen handling, which the terminal
       exposes to assistive technology.
   * - 502.3.1 Object Information
     - Partially Supports
     - The terminal exposes paf's text and cursor, not objects. See 4.1.2.
   * - 502.3.2 Modification of Object Information
     - Not Applicable
     -
   * - 502.3.3 Row, Column, and Headers
     - Not Applicable
     - paf shows no data tables.
   * - 502.3.4 Values
     - Supports
     - Unread counts and states are text.
   * - 502.3.5 Modification of Values
     - Not Applicable
     -
   * - 502.3.6 Label Relationships
     - Partially Supports
     - Labels are text next to what they label, with no programmatic link.
   * - 502.3.7 Hierarchical Relationships
     - Partially Supports
     - The sidebar's sections are text headings over their entries.
   * - 502.3.8 Text
     - Supports
     - All of paf's output is text the terminal exposes.
   * - 502.3.9 Modification of Text
     - Supports
     - The input line is ordinary terminal input, and typed characters
       are echoed.
   * - 502.3.10 List of Actions
     - Supports
     - The menu lists, in words, what can be done with the selected item.
   * - 502.3.11 Actions on Objects
     - Supports
     - Every action works from the keyboard.
   * - 502.3.12 Focus Cursor
     - Supports
     - From 2.8.0 the terminal's cursor follows the selection after Up or
       Down, and is in the input line otherwise.
   * - 502.3.13 Modification of Focus Cursor
     - Supports
     -
   * - 502.3.14 Event Notification
     - Partially Supports
     - Events reach assistive technology as changed text: a new message
       is read when it arrives. There are no separate notifications.
   * - 502.4 Platform Accessibility Features
     - Supports
     - paf does not interfere with keyboard features such as sticky keys.
       It has no timing that would defeat them.
   * - 503.2 User Preferences
     - Supports
     - paf uses the terminal's font and default colours, and honours
       ``NO_COLOR``.
   * - 503.3 Alternative User Interfaces
     - Supports
     - The ``paf`` subcommands are a plain-text alternative to the TUI,
       with the platform's accessibility.
   * - 503.4 User Controls for Captions and Audio Description
     - Not Applicable
     - No media.
   * - 504 Authoring Tools
     - Not Applicable
     - paf does not create web content.

Chapter 6: Support Documentation and Services
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 28 18 54

   * - Criteria
     - Conformance Level
     - Remarks and Explanations
   * - 602.2 Accessibility and Compatibility Features
     - Supports
     - This page.
   * - 602.3 Electronic Support Documentation
     - Supports
     - See the WCAG 2.0 report. ``man paf`` is plain text.
   * - 602.4 Alternate Formats for Non-Electronic Support Documentation
     - Not Applicable
     - All documentation is electronic.
   * - 603.2 Information on Accessibility and Compatibility Features
     - Supports
     - Support is through GitHub issues. This page describes the
       accessibility features.
   * - 603.3 Accommodation of Communication Needs
     - Supports
     - Support is in writing.
