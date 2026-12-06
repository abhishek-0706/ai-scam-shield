"""The social-engineering lexicon.

Every entry carries the explanation that will be shown to the user, written in
plain language and tied to the mechanism rather than to a keyword. A pattern
fires on the text; the explanation says why that pattern is how the scam works.

Two decisions shape this file.

**Proximity, not adjacency.** A scam rarely puts its clues in one sentence. The
threat is in line one, the payment handle is in line four. Detectors built from
`near(a, b)` therefore look for two ideas within a window of characters that
crosses sentences and line breaks, which is how these messages are actually
written.

**Hinglish is first-class.** Roman-script Hindi is the ordinary register of
Indian fraud over WhatsApp and SMS. `turant`, `band ho jayega`, `paise bhejo`
and `giraftar` are in the vocabulary next to their English equivalents, and the
language a message is written in is never itself treated as evidence.
"""

import re


def P(pid, label, severity, rx, why, types=(), veto=None, flags=re.I):
    """A detector.

    `veto` is the other half of the job. "Do not share this OTP with anyone" and
    "share this OTP with me" contain the same words; a detector that cannot tell
    them apart flags every genuine bank message a user receives, and a tool that
    cries wolf on real messages is worse than no tool. The veto pattern is tested
    against a window around each match and suppresses it when it hits.
    """
    return {
        "id": pid,
        "label": label,
        "severity": severity,
        "rx": re.compile(rx, flags),
        "veto": re.compile(veto, flags) if veto else None,
        "why": why,
        "types": tuple(types),
    }


def near(a, b, n=140):
    """`a` within n characters of `b`, in either order, across line breaks."""
    gap = r"[\s\S]{0," + str(n) + r"}?"
    return r"(?:" + a + r")" + gap + r"(?:" + b + r")|(?:" + b + r")" + gap + r"(?:" + a + r")"


# --- vocabulary ------------------------------------------------------------

ASK = (r"\b(share|shar[ei]|send|sent|tell|provide|give|forward|confirm|submit|enter|type|"
       r"fill|read\s*out|dictate|whatsapp|bhej|bhejo|bheje|batao|bata|bataye|batana|"
       r"d[eo]\s*d[eo]|dijiye|likho|daal|daliye)\b"
       r"|(भेज|भेजिए|भेजो|बताइए|बताओ|दीजिए|डालिए|साझा)")

OTP = (r"\b(otp|o\.?\s?t\.?\s?p\b|one[\s-]?time\s*(pass(word)?|code|pin)|verification\s*code|"
       r"security\s*code|confirmation\s*code|6[\s-]?digit\s*(code|number|pin)|4[\s-]?digit\s*code|"
       r"code\s*(that\s*)?(you\s*)?(received|aaya|aayega))\b")

SECRET = (r"\b(password|pass\s*word|passcode|m[\s-]?pin|mpin|upi\s*pin|atm\s*pin|card\s*pin|"
          r"debit\s*card\s*pin|cvv|cvc|card\s*number|card\s*no|expiry\s*date|"
          r"net\s*banking\s*(id|password)|internet\s*banking\s*password|login\s*(id|password|credentials)|"
          r"user\s*id\s*and\s*password|pin\s*number|security\s*question)\b")

ID_DOC = (r"\b(aadhaar|aadhar|आधार|pan\s*(card|number|no\b)|pan\s*detail|voter\s*id|"
          r"account\s*(number|no\b|details)|a/c\s*(number|no\b)|ifsc|passbook|cheque\s*(book|photo)|"
          r"selfie\s*with|photo\s*of\s*your\s*(aadhaar|pan|card))\b")

PAY_VERB = (r"\b(pay|paid|payment|transfer|deposit|remit|send\s*(the\s*)?(money|amount|rs|inr)|"
            r"paise\s*(bhej|do|dal)|amount\s*bhej|credit\s*to|recharge|top[\s-]?up)\b"
            r"|(पैसे\s*(भेज|वापस)|वापस\s*भेज|भुगतान|रुपये\s*भेज)")

MONEY = r"(\b(rs\.?|inr|₹)\s*\d[\d,]*|\b\d[\d,]{2,}\s*(rupees|rs\b)|\b\d+(\.\d+)?\s*(lakh|lac|crore|k\b))"

LINKY = (r"\b(click|tap|open|visit|follow|browse|go\s*to)\b[^\n]{0,24}\b(link|url|website|site|here|"
         r"below|portal|form|page)\b|\bclick\s*here\b|\blink\s*(par|pe|me|below|here|niche)\b|"
         r"\b(is|this)\s*link\b|\bbelow\s*link\b")

URGENT = (r"\b(within|in|before|only)\s*(the\s*next\s*)?\d{1,3}\s*(hours?|hrs?|minutes?|mins?|ghant|minute)\w*\b"
          r"|\b(immediately|urgent(ly)?|right\s*now|at\s*once|today\s*itself|tonight|turant|abhi|"
          r"jaldi|foran|asap)\b"
          r"|\blast\s*(warning|chance|reminder|notice)\b|\bfinal\s*(notice|warning|reminder)\b"
          r"|\b(expir|lapse|close)\w*\s*(today|tonight|in\s*\d|soon|midnight)\b"
          r"|\bsession\s*expires?\b|\bexpires?\s*in\s*\d"
          r"|\b(aaj|aj)\s*(raat|hi|shaam)\b|\btime\s*is\s*running\s*out\b"
          r"|(तुरंत|अभी|जल्दी|आज\s*रात|आज\s*ही|अंतिम\s*चेतावनी)")

THREAT_SERVICE = (r"\b(block|blocked|blocking|suspend|suspended|deactivat|disconnect|terminat|"
                  r"freez|frozen|clos(e|ed|ure)|lock(ed)?|cancel(led)?|barred|seiz)\w*\b"
                  r"[\s\S]{0,60}?\b(account|card|service|connection|sim|number|policy|benefit|"
                  r"subscription|wallet|upi|electricity|supply|power|mobile\s*number|sim\s*card)\b"
                  r"|\b(account|card|sim|connection|service|khata|bijli|supply|mobile\s*number)\b"
                  r"[\s\S]{0,60}?"
                  r"\b(block|suspend|deactivat|disconnect|terminat|freez|band\s*(ho|kar)|"
                  r"bandh\s*(ho|kar)|kat\s*(jay|di))\w*\b"
                  r"|(कनेक्शन|बिजली|खाता|कार्ड)[\s\S]{0,60}?(काट\s*दिया|कट\s*जाएगा|बंद\s*(कर|हो)|निलंबित)")

LEGAL = (r"\b(arrest|arrested|giraftar|gireftar|warrant|non[\s-]?bailable|f\.?i\.?r\b|fir\s*(darj|filed|registered)|"
         r"court\s*(notice|summons|case|order)|summons|legal\s*action|police\s*(case|complaint|custody|station)|"
         r"\bcbi\b|central\s*bureau|enforcement\s*directorate|\bed\s*(ke|se|officer|department|office)|"
         r"narcotic|money\s*laundering|hawala|customs\s*(department|office|duty\s*officer)|"
         r"digital\s*(arrest|custody)|cyber\s*(cell|crime\s*branch)|income\s*tax\s*department|"
         r"anti[\s-]?terror|interpol|court\s*me\s*pesh|illegal\s*activit|investigating\s*officer|"
         r"department\s*of\s*telecommunication|legal\s*(notice|proceeding)|prosecut)\b"
         r"|(साइबर\s*सेल|शिकायत\s*दर्ज|गिरफ्तार|पुलिस|अदालत|कानूनी\s*कार्रवाई)")

AUTHORITY = (r"\b(i\s*am|this\s*is|calling\s*from|on\s*behalf\s*of|main\s*\w+\s*se|bol\s*raha|"
             r"speaking\s*from|from\s*the)\b[\s\S]{0,60}?"
             r"\b(officer|inspector|sub[\s-]?inspector|manager|executive|department|bureau|bank|"
             r"customer\s*care|support\s*team|helpline|government|ministry|unit|headquarters|"
             r"intelligence|commissioner|branch)\b")

FEE = (r"\b(processing|registration|activation|verification|clearance|customs|handling|security|"
       r"refundable|convenience|service|gst|tax|duty|delivery|courier|shipping|membership|platform|"
       r"unlock|commission|insurance|legal|token|advance)\s*"
       r"(fee|fees|charge|charges|amount|deposit|payment|money)\b"
       r"|\b(fee|charges|amount)\s*of\s*(rs\.?|inr|₹)?\s*\d")

CLAIM = (r"\b(to\s*(claim|receive|release|unlock|activate|confirm|collect|get|withdraw|process)|"
         r"before\s*(we\s*can\s*)?(release|credit|deliver)|in\s*order\s*to\s*(receive|claim|get))\b")

INSTALL = (r"\b(install|download|sideload|setup|apk|app\s*install)\b[\s\S]{0,60}?"
           r"\b(app|apk|application|software|file|link)\b"
           r"|\b(anydesk|any\s*desk|teamviewer|team\s*viewer|quick\s*support|quicksupport|rustdesk|"
           r"airdroid|ultraviewer|screen\s*(share|sharing|mirror))\b")

INFECTED = (r"\b(virus|viruses|malware|trojan|spyware|hacked|compromised|infected|breach|"
            r"unusual\s*(activity|login|sign[\s-]?in|transaction)|suspicious\s*(activity|transaction|"
            r"login|attempt)|unauthori[sz]ed\s*(access|transaction|login)|security\s*(alert|warning)|"
            r"system\s*warning|device\s*is\s*at\s*risk|licen[cs]e\s*(has\s*)?(expired|invalid)|"
            r"unlicensed|activation\s*required|software\s*(piracy|compliance))\b")

CONTACT_ACTION = (r"\b(call|contact|dial|whatsapp|reach|connect|press\s*\d|speak\s*to|"
                  r"click|visit|verify|secure\s*your|resolve|helpline)\b")

INVEST = (r"\b(invest(ment|ing)?|trading|trade|stock|share\s*market|forex|crypto|bitcoin|mutual\s*fund|"
          r"ipo|portfolio|capital|deposit|scheme|plan|profit|returns?|roi|wealth|signal\s*group|"
          r"pre[\s-]?market\s*call)\b")

SURE_THING = (r"\b(guarantee(d|s)?|assured|100\s*(%|percent)\s*(safe|secure|guaranteed|sure)|"
              r"zero\s*(loss|risk)|no\s*risk|risk[\s-]?free|fixed\s*(return|profit|income)|"
              r"sure[\s-]?shot|confirm(ed)?\s*profit|double\s*(your\s*)?(money|capital|investment)|"
              r"paisa\s*double|guaranteed\s*allotment)\b")

PCT_RETURN = (r"\b\d{1,3}\s*(%|percent|pct)\b[\s\S]{0,40}?\b(daily|weekly|monthly|per\s*(day|week|month)|"
              r"return|profit|guaranteed|assured|last\s*month)\b"
              r"|\b(daily|weekly|monthly)\b[\s\S]{0,30}?\b\d{1,3}\s*(%|percent)\b")

JOB_LURE = (r"\b(work\s*from\s*home|part[\s-]?time\s*(job|work)|online\s*job|home\s*based\s*(job|work)|"
            r"daily\s*payout|daily\s*payment|no\s*(interview|experience|qualification|investment)\s*"
            r"(required|needed|hai)?|students?\s*and\s*housewi|freelance\s*task|simple\s*task)\b")

JOB_TASK = (r"\b(like|rate|review|subscribe|follow|watch)\s*(the\s*|our\s*)?"
            r"(videos?|youtube|hotels?|products?|channels?|reels?|posts?|pages?)\b"
            r"|\bscreenshot\s*(bhej|send|share)|\bprepaid\s*task\b|\bmerchant\s*task\b|\btask\s*commission\b")

EARN = (r"\b(earn|income|salary|payout|commission|kama|kamaye|kamao)\b[\s\S]{0,40}?" + MONEY +
        r"|" + MONEY + r"[\s\S]{0,30}?\b(per\s*(day|video|task|hour)|daily|roz|everyday|per\s*month)\b")

PRIZE = (r"\b(you\s*(have|'ve)?\s*(won|win)|congratulations|congrats|badhai|lucky\s*(draw|winner|customer)|"
         r"bumper\s*(prize|offer|lottery)|\bkbc\b|kaun\s*banega|jackpot|lottery|prize\s*money|"
         r"selected\s*as\s*(the\s*)?winner|winner\s*of\s*the|lucky\s*coupon|scratch\s*and\s*win)\b")

LOAN = (r"\b(instant|quick|easy|urgent|fast|turant)\s*(personal\s*)?loan\b"
        r"|\bloan\s*(approved|sanction(ed)?|pre[\s-]?approved|offer|amount\s*ready)\b"
        r"|\bpre[\s-]?approved\s*(personal\s*)?loan\b|\bloan\s*without\s*(documents?|cibil)\b")

NO_CHECKS = (r"\b(without|no|bina)\s*(any\s*)?(documents?|document|cibil|credit\s*(check|score|history)|"
             r"collateral|guarantor|security|kyc|verification|paperwork)\b")

PARCEL = (r"\b(parcel|package|shipment|consignment|courier|delivery|order|packet)\b")

PARCEL_PROBLEM = (r"\b(held|hold|stuck|pending|suspend|customs|undelivered|failed|unable\s*to\s*deliver|"
                  r"incomplete\s*(address|details)|wrong\s*address|redeliver|reschedul|clearance|"
                  r"duty|detained|seized)\w*\b")

ELEC = (r"\b(electricity|power|bijli|energy\s*bill|meter|supply|discom|vidyut)\b"
        r"|(बिजली|विद्युत|कनेक्शन|मीटर)")

ELEC_CUT = (r"\b(disconnect|disconnection|cut\s*off|cut\s*at|discontinu|shut\s*(down|off)|"
            r"band\s*(ho|kar|kiya)|kat\s*(di|jay)|bill\s*not\s*updated|previous\s*month\s*bill|"
            r"pending\s*bill|unpaid\s*bill)\w*\b"
            r"|(काट\s*दिया|कट\s*जाएगा|बंद\s*कर|बकाया|बिल\s*अपडेट\s*नहीं)")

SECRECY = (r"\b(do\s*not|don'?t|never|mat|nahi)\s*(tell|inform|discuss|share\s*this\s*with|disclose|"
           r"batana|bataye|bolna|reveal|mention)\b[\s\S]{0,40}?"
           r"\b(anyone|anybody|family|wife|husband|parents|police|bank|friends|kisi|ghar)\b"
           r"|\bkeep\s*(this\s*)?(confidential|secret|between\s*us|to\s*yourself)\b"
           r"|\bstay\s*on\s*(the\s*)?(call|line|video)\b"
           r"|\b(camera|video)\s*(on\s*rakh|band\s*nahi|must\s*stay\s*on|should\s*not\s*be\s*turned)\w*"
           r"|\bkisi\s*(ko|se)\s*(mat|nahi)\b|\bstrictly\s*confidential\b")

INTIMATE = (r"\b(screen\s*record(ed|ing)?|recorded\s*(your|the)\s*(video|call|screen)|nude|naked|"
            r"intimate|private\s*(video|photos?|clip|moment)|morph(ed)?\s*(photo|video|image)|"
            r"objectionable\s*(video|content))\b")

EXPOSE = (r"\b(viral|upload|post|publish|send\s*(it\s*)?to\s*your|share\s*with\s*your|contacts?|"
          r"friends|family|facebook|youtube|instagram|relatives|office|colleagues)\b")

AFFECTION = (r"\b(i\s*(love|miss|trust|need)\s*you|my\s*(dear|love|darling|sweetheart|jaan)|"
             r"we\s*are\s*(soulmates|meant)|can'?t\s*wait\s*to\s*meet\s*you|our\s*future\s*together)\b")

GIFT_STUCK = (r"\b(gift|parcel|package|box)\b[\s\S]{0,60}?\b(stuck|held|customs|airport|clearance|"
              r"duty|release)\b")

DONATE = (r"\b(donate|donation|daan|contribute|relief\s*fund|chanda|help\s*(us|save|them)|"
          r"fund\s*raising|crowdfund)\b")

EMOTIVE = (r"\b(dying|critical|icu|surgery|cancer|orphan|flood|earthquake|starving|last\s*chance|"
           r"god\s*bless|punya|save\s*a\s*life|emergency)\b")

UPI_HANDLE = (r"\b[a-z0-9][a-z0-9._-]{2,}@(okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|apl|upi|"
              r"airtel|freecharge|jupiteraxis|fam|naviaxis|yespop|abfspay|axisb|hdfcbank|icici|sbi)\b")

RECEIVE = (r"\b(receive|refund|credit(ed)?|get\s*(your\s*)?money|cashback|money\s*back|"
           r"paisa\s*(aa|mil)|amount\s*will\s*be\s*credited|claim\s*your)\b")

APPROVE_REQ = (r"\b(accept|approve|confirm|authori[sz]e|allow)\b[\s\S]{0,50}?"
               r"\b(request|collect\s*request|payment\s*request|mandate|notification)\b"
               r"|\b(enter|put|type|daal|dalo)\s*(your\s*)?(upi\s*)?pin\b"
               r"|\bscan\s*(this\s*|the\s*)?(qr|q\.r\.?|code|barcode)\b")

KYC = (r"\b(kyc|re[\s-]?kyc|e[\s-]?kyc|know\s*your\s*customer)\b"
       r"|\b(verify|update|re[\s-]?activate|revalidate|re[\s-]?submit|complete|renew)\b"
       r"[\s\S]{0,50}?\b(your\s*)?(account|details|profile|documents?|information|pan|aadhaar|"
       r"mobile\s*number|address|record)\b")

NEGATED_ASK = (r"\b(do\s*not|do\s?n[o']t|don'?t|never|no\s*one|nobody|not|mat|nahi)\s*"
               r"(ever\s*)?(share|disclose|tell|give|forward|reveal|provide|send|batao|batana)\b"
               r"|\bwill\s*never\s*(ask|call|request)\b"
               r"|\b(bank|we|our)\s*(staff|official|employee|executive)s?\s*(never|will\s*never|do\s*not|don'?t)\b"
               r"|\bbeware\s*of\b|\bkeep\s*(it|this)\s*(safe|confidential)\b"
               r"|\bis\s*your\s*(otp|one\s*time)")


# --- detectors -------------------------------------------------------------

PATTERNS = [
    # ---- credential and OTP theft -------------------------------------------
    P("ask_otp", "Asks for an OTP or verification code", "critical",
      near(ASK, OTP, 70),
      "An OTP exists to prove it is you. Anyone who asks you to pass it on is asking for "
      "the one thing that completes their transaction, not yours. No bank, wallet, delivery "
      "agent or government officer ever needs it.",
      ["otp_theft", "upi_fraud"], veto=NEGATED_ASK),

    P("ask_credentials", "Asks for a password, PIN, CVV or card number", "critical",
      near(ASK, SECRET, 90),
      "Secrets like a PIN or CVV are never collected by the organisation that issued them. "
      "They already know them; only an outsider has to ask.",
      ["phishing", "otp_theft"], veto=NEGATED_ASK),

    P("ask_id_documents", "Asks for Aadhaar, PAN or full account details", "high",
      near(ASK, ID_DOC, 90),
      "Identity documents sent over chat or a web form are reused to open accounts and take "
      "loans in your name. Real KYC happens inside the app or branch you already use.",
      ["kyc", "phishing"], veto=NEGATED_ASK),

    # ---- urgency, threat, authority -----------------------------------------
    P("deadline_pressure", "Hard deadline or urgency pressure", "high", URGENT,
      "A countdown is there to stop you checking. Real account problems do not resolve "
      "themselves in two hours, and no genuine service punishes you for verifying first.",
      ["phishing", "kyc", "electricity"]),

    P("threat_block", "Threatens to block, suspend or disconnect something", "high",
      THREAT_SERVICE,
      "Loss framing works faster than reward framing, so scams threaten removal of something "
      "you already have. Check the status in the official app and the threat disappears.",
      ["phishing", "kyc", "electricity"]),

    P("threat_legal", "Invokes police, courts, customs or an arrest", "critical", LEGAL,
      "Indian agencies do not open cases over WhatsApp, video call or SMS, do not take fines "
      "by UPI, and cannot place anyone under 'digital arrest' — that phrase does not exist "
      "in law.",
      ["digital_arrest", "phishing"]),

    P("secrecy", "Demands secrecy or keeps you on the line", "high", SECRECY,
      "Isolation is the control step. A real investigation or bank process survives you "
      "telling your family or calling the official number; a scam does not.",
      ["digital_arrest", "romance", "investment", "sextortion"]),

    P("authority_impersonation", "Claims to be an official or company representative",
      "medium", AUTHORITY,
      "Anyone can claim a title in a message. The claim itself carries no verification, and "
      "it is cheap to make, which is why it appears in almost every scam script.",
      ["digital_arrest", "tech_support", "phishing"]),

    # ---- money movement ------------------------------------------------------
    P("advance_fee", "Asks for a fee before you receive anything", "critical",
      FEE + r"|" + near(PAY_VERB, CLAIM, 120),
      "Money flows to you, not from you. Any prize, refund, loan, parcel or job that first "
      "requires a payment is the whole scam in one step.",
      ["lottery", "loan_app", "parcel", "job", "fake_store"],
      veto=r"\b(no|free|without|zero|nil|waived)\s*\w{0,14}\s*(fee|fees|charge|charges|cost)\b"
           r"|\b(fee|charge)s?\s*(is\s*)?(waived|free|nil)\b"),

    P("upi_collect", "Asks you to approve a request or enter a PIN to receive money",
      "critical", near(APPROVE_REQ, RECEIVE, 160),
      "Receiving money never needs your UPI PIN and never needs you to scan a QR code. The "
      "PIN and the scan authorise money leaving your account. This single rule stops most "
      "UPI fraud.",
      ["upi_fraud"]),

    P("pin_to_receive", "Mentions entering a PIN or scanning a code at all", "high",
      APPROVE_REQ,
      "Approving a collect request, entering a UPI PIN or scanning a QR code are all ways of "
      "sending money. None of them is ever needed to receive it.",
      ["upi_fraud"]),

    P("upi_id", "Contains a personal UPI handle to pay", "medium", UPI_HANDLE,
      "A personal UPI handle is an individual's wallet. Organisations collect through named "
      "merchant accounts, and the handle shown here is not tied to the brand in the message.",
      ["upi_fraud", "lottery", "fake_store", "charity"]),

    P("crypto_wallet", "Contains a crypto wallet address", "high",
      r"\b(bc1[a-z0-9]{20,}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[A-Za-z0-9]{33})\b",
      "Crypto transfers cannot be reversed or traced back to a person by you or by your bank. "
      "Asking for payment this way removes every protection you have.",
      ["investment", "sextortion", "romance"]),

    P("gift_card", "Asks for gift cards or vouchers", "high",
      near(r"\b(gift\s*card|google\s*play\s*(card|code|voucher)|amazon\s*(gift|pay)\s*(card|code|voucher)|"
           r"itunes\s*card|steam\s*(card|wallet)|voucher\s*code)\b",
           r"\b(buy|purchase|send|share|photo|scratch|code|redeem)\b", 90),
      "Gift card codes are untraceable cash. No employer, tax office or supplier settles a "
      "genuine obligation this way.",
      ["phishing", "job"]),

    P("bank_detail_harvest", "Asks for your bank details so they can send you money",
      "high", near(ID_DOC, r"\b(transfer|credit|refund|salary|prize|send\s*money|deposit\s*the)\b", 110),
      "Account number and IFSC are enough to attempt mandates and to make a convincing "
      "follow-up call. A genuine refund goes back to the account that paid, with no form "
      "to fill.",
      ["phishing", "job", "lottery"]),

    # ---- offer too good -------------------------------------------------------
    P("prize_win", "Says you have won something you did not enter", "high", PRIZE,
      "You cannot win a draw you never entered. The prize exists only to make the fee, the "
      "form or the link feel worth it.",
      ["lottery"]),

    P("guaranteed_returns", "Promises guaranteed or outsized returns", "critical",
      near(SURE_THING, INVEST, 160) + r"|" + PCT_RETURN,
      "No regulated investment guarantees a return, and SEBI-registered advisers are "
      "forbidden from promising one. A fixed percentage is the signature of a payout scheme "
      "funded by later victims.",
      ["investment"]),

    P("easy_money_job", "Offers high pay for trivial work", "high",
      near(JOB_LURE, EARN, 200) + r"|" + near(JOB_TASK, EARN, 200) +
      r"|" + near(JOB_LURE, JOB_TASK, 200),
      "Task jobs pay small amounts first so the deposit later feels safe. The work is not "
      "the product; your top-up is.",
      ["job"]),

    P("instant_loan", "Offers an instant loan, or one with no checks", "high",
      LOAN + r"|" + near(r"\bloan\b", NO_CHECKS, 120),
      "Lending without any credit check is not a business model; harvesting your contacts "
      "and photos from the app you install is. RBI-registered lenders always verify.",
      ["loan_app"]),

    # ---- delivery and utility pretexts ---------------------------------------
    P("parcel_stuck", "Says a parcel is held and needs payment or details", "high",
      near(PARCEL, PARCEL_PROBLEM, 140),
      "Couriers resolve address problems through the app and the tracking number you already "
      "have. Customs duty is never collected by SMS link.",
      ["parcel"]),

    P("electricity_cut", "Threatens an electricity disconnection", "high",
      near(ELEC, ELEC_CUT, 160),
      "Electricity boards send printed notices and bill through official apps. The late-night "
      "SMS with a personal number is a script, usually ending in a remote-access app.",
      ["electricity"]),

    P("remote_access", "Asks you to install an app or share your screen", "critical", INSTALL,
      "A remote-access tool gives the caller your screen, your SMS and your banking app. This "
      "is the step that converts a convincing story into an emptied account.",
      ["tech_support", "electricity", "loan_app"]),

    P("tech_support_virus", "Claims your device or account is infected or compromised",
      "high", near(INFECTED, CONTACT_ACTION, 220),
      "A genuine security alert points you back into the official app and never supplies the "
      "phone number you should call. The number in the message reaches the attacker.",
      ["tech_support", "phishing"]),

    # ---- relationship and coercion -------------------------------------------
    P("sextortion", "Threatens to publish private images or a recording", "critical",
      near(INTIMATE, EXPOSE, 200),
      "The recording usually does not exist, and paying confirms you will pay again. This is "
      "reportable at 1930 and the police act on it.",
      ["sextortion"]),

    P("romance_pretext", "Builds a relationship, then introduces money", "medium",
      near(AFFECTION, r"\b(money|transfer|send|gift|customs|hospital|emergency|stuck|invest|"
                      r"ticket|visa|fees)\b", 200) + r"|" + GIFT_STUCK,
      "Affection established over weeks is the setup cost; the request that follows is the "
      "product. The pattern is consistent enough to name before the money is sent.",
      ["romance"]),

    P("charity_appeal", "Emotional appeal for urgent donations", "medium",
      near(DONATE, EMOTIVE, 200),
      "Registered charities publish an 80G number and collect through their own verified "
      "pages. Urgency plus a personal payment handle is the common fake.",
      ["charity"]),

    # ---- account pretexts and delivery mechanics ------------------------------
    P("account_verify_pretext", "Says you must verify, update or re-KYC your account",
      "high", KYC,
      "KYC updates happen inside the bank's own app or at a branch. A KYC request that "
      "arrives with a link is the most common banking scam in India.",
      ["kyc", "phishing"]),

    P("generic_greeting", "Generic greeting instead of your name", "low",
      r"\b(dear\s*(customer|user|sir\s*/\s*madam|sir/madam|account\s*holder|member|subscriber|"
      r"beneficiary|winner)|dear\s*valued\s*customer|hello\s*dear|respected\s*sir)\b",
      "An organisation you hold an account with knows your name. Bulk messages do not.",
      ["phishing", "lottery"]),

    P("reply_to_personal", "Points you at a personal number or unofficial channel", "medium",
      r"\b(whatsapp|message|msg|call|contact|dial|ping)\s*(me|us|on|at|karo|kare)?\b[^\n]{0,20}"
      r"(\+?\d[\d\s-]{8,}|\b\d{10}\b)"
      r"|\bfor\s*(any\s*)?(help|query|support|assistance|detail)\w*\s*(call|contact|whatsapp|dial)\b"
      r"|\b(t\.me/|telegram\s*(group|channel|id)|join\s*(our|the)\s*(group|channel))\b"
      r"|\bpress\s*\d\b|(संपर्क\s*करें)",
      "Official support numbers are printed on your card, your bill and the brand's own site. "
      "A number supplied inside the message is the sender's number, verifying nothing.",
      ["phishing", "tech_support", "job", "investment"]),

    P("click_link_now", "Pushes you to a link as the only action", "medium", LINKY,
      "The link is the payload. Reaching the same page by typing the address yourself, or "
      "opening the app, costs nothing and removes the risk entirely.",
      ["phishing", "kyc"]),

    P("shouty_punctuation", "Alarm formatting", "low",
      r"[!]{2,}|[?]{3,}|\b[A-Z]{4,}\s+[A-Z]{4,}\s+[A-Z]{4,}\b",
      "Sloppiness and alarm formatting are weak evidence on their own — plenty of real "
      "messages shout — but they add up alongside the stronger signals.",
      []),

    # ---- negative evidence ----------------------------------------------------
    P("safe_otp_notice", "Reads like a genuine OTP notice", "safe",
      r"\b(is\s*your\s*(otp|one\s*time\s*password|verification\s*code)|otp\s*(is|for))\b"
      r"[\s\S]{0,200}?\b(do\s*not|do\s?n[o']t|don'?t|never)\s*(ever\s*)?share\b"
      r"|\b(bank|we|our\s*staff)\s*(staff\s*)?(will\s*)?never\s*(ask|call\s*you\s*for)\b",
      "The message states a code and warns against sharing it, rather than asking for one.",
      []),

    P("safe_txn_alert", "Reads like a settled transaction alert", "safe",
      r"\b(debited|credited|withdrawn|deposited|spent|received|paid)\b[\s\S]{0,80}?"
      r"\b(a/c|acct|account|card)\s*(no\.?\s*)?(ending\s*)?[xX*]{2,}\s*\d{2,}"
      r"|\b[xX*]{3,}\d{3,}\b[\s\S]{0,60}?\b(debited|credited|balance)\b",
      "A masked account number and a settled amount describe something that already happened, "
      "with nothing being asked of you.",
      []),

    P("safe_no_ask", "Routes you back to the official app with no reply path", "safe",
      r"\b(for\s*more\s*details\s*(visit|login\s*to|check)\s*(the\s*)?(app|our\s*website|your\s*account)|"
      r"this\s*is\s*an\s*automated\s*(message|notification|alert)|do\s*not\s*reply\s*to\s*this|"
      r"track\s*(it\s*)?(in|on)\s*the\s*\w+\s*app|check\s*the\s*app\s*for)\b",
      "Automated notices that route you back into the official app, with no reply path, are "
      "how real services communicate.",
      []),

    P("safe_code_states_value", "States the code rather than asking for one", "safe",
      r"\b(otp|code|pin)\b[^\n]{0,24}\b\d{4,6}\b|\b\d{4,6}\b[^\n]{0,20}\b(is\s*your|otp|code)\b",
      "The message contains the code itself. A message that tells you a number is a "
      "notification; a message that wants the number is a request.",
      []),

    P("safe_known_sender_ref", "Carries a reference number you can look up", "safe",
      r"\b(order\s*(id|no\.?|number)|booking\s*(id|ref)|tracking\s*(id|no\.?|number)|awb|"
      r"reference\s*(no\.?|number)|txn\s*(id|no)|utr)\b\s*[:#]?\s*[A-Z0-9]{6,}",
      "A reference you can independently look up inside the service is something a scam "
      "usually cannot supply.",
      []),
]

# Combinations that are worth more than the sum of their parts.
COMBOS = [
    {
        "id": "combo_credential_plus_link",
        "needs": ({"ask_credentials", "ask_otp", "ask_id_documents", "account_verify_pretext"},
                  {"url_brand_impersonation", "url_typosquat", "url_shortener", "url_punycode",
                   "url_risky_tld", "url_ip_host", "url_hyphen_stuffing"}),
        "label": "Credential request pointed at a domain the brand does not own",
        "severity": "critical",
        "why": "Each half is suspicious; together they are the complete phishing mechanism — "
               "the pretext that makes you act and the page that captures what you type.",
    },
    {
        "id": "combo_authority_plus_payment",
        "needs": ({"threat_legal", "authority_impersonation"},
                  {"upi_id", "upi_collect", "pin_to_receive", "crypto_wallet", "advance_fee",
                   "bank_detail_harvest"}),
        "label": "Official-sounding threat that ends in a payment",
        "severity": "critical",
        "why": "No Indian agency settles a fine, a bail amount or a 'verification deposit' by "
               "UPI, bank transfer or crypto. The payment instruction is the proof.",
    },
    {
        "id": "combo_prize_plus_fee",
        "needs": ({"prize_win", "guaranteed_returns", "instant_loan", "easy_money_job"},
                  {"advance_fee", "upi_id", "bank_detail_harvest", "crypto_wallet"}),
        "label": "Promised payout that requires you to pay first",
        "severity": "critical",
        "why": "The gain is hypothetical and the payment is real. Reversing that order is the "
               "single test that defeats this family of scams.",
    },
    {
        "id": "combo_isolation_plus_threat",
        "needs": ({"secrecy"}, {"threat_legal", "threat_block", "sextortion"}),
        "label": "A threat combined with a demand for silence",
        "severity": "critical",
        "why": "Cutting you off from anyone who would recognise the script is a coercion "
               "technique, not a procedure. It has no legitimate counterpart.",
    },
    {
        "id": "combo_remote_access_plus_pretext",
        "needs": ({"remote_access"},
                  {"tech_support_virus", "electricity_cut", "instant_loan", "parcel_stuck",
                   "authority_impersonation", "account_verify_pretext"}),
        "label": "A story that ends with installing software",
        "severity": "critical",
        "why": "The pretext only has to last long enough to get the app installed. After that "
               "the attacker no longer needs the story.",
    },
    {
        "id": "combo_urgency_plus_link",
        "needs": ({"deadline_pressure", "threat_block"},
                  {"click_link_now", "url_shortener", "url_risky_tld", "url_brand_impersonation"}),
        "label": "A deadline attached to a link",
        "severity": "high",
        "why": "Urgency exists to stop you looking at the address. The two together are the "
               "most common shape of a phishing SMS.",
    },
]

SEVERITY_WEIGHT = {"critical": 36, "high": 22, "medium": 12, "low": 5, "safe": -14}

SCAM_TYPE_LABELS = {
    "phishing": "Phishing",
    "upi_fraud": "UPI payment fraud",
    "digital_arrest": "Digital arrest / fake law enforcement",
    "kyc": "Fake KYC or account verification",
    "loan_app": "Predatory loan app",
    "job": "Fake job or task-based work",
    "lottery": "Lottery or prize scam",
    "parcel": "Parcel or customs scam",
    "tech_support": "Fake tech support",
    "investment": "Investment or trading scam",
    "romance": "Romance or relationship fraud",
    "charity": "Fake charity appeal",
    "fake_store": "Fraudulent shopping site",
    "otp_theft": "OTP theft",
    "electricity": "Electricity disconnection scam",
    "sextortion": "Sextortion",
    "none": "No specific scam pattern",
}
