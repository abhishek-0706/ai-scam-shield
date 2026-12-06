"""Turning a verdict into something a person can act on.

Detection is the easy half. The guidance below is written so that someone who
is frightened, in a hurry, or not technical can follow it: one safe next step,
one thing never to do, and a way to verify through a channel the sender does
not control.
"""

REPORT_CHANNELS = [
    {"name": "National Cyber Crime Reporting Portal",
     "how": "File a complaint online. Financial fraud has its own fast-track form.",
     "contact": "https://cybercrime.gov.in"},
    {"name": "Cyber crime helpline 1930",
     "how": "Call as soon as money has moved. Reporting early gives the banks the best "
            "chance of freezing the transfer before it is withdrawn.",
     "contact": "1930"},
    {"name": "Chakshu, on Sanchar Saathi",
     "how": "Report the fraudulent SMS, call or WhatsApp number itself so the connection "
            "can be disconnected.",
     "contact": "https://sancharsaathi.gov.in"},
    {"name": "Your bank's official number",
     "how": "Use the number printed on your card or inside the bank's own app. Never the "
            "number given in the message.",
     "contact": "Printed on your debit or credit card"},
]

# What to do instead, per scam family. The first entry is the single most useful
# action; the interface shows it first for that reason.
PLAYBOOK = {
    "otp_theft": {
        "do": ["Hang up or stop replying. The code stays with you.",
               "If you already shared it, open your banking app and block the card or freeze "
               "the account from inside the app, then call the number on your card.",
               "Change the password of any account tied to that code."],
        "never": ["Never read out, forward or type an OTP anywhere except the official app or "
                  "site you opened yourself."],
        "verify": ["Call your bank on the number printed on your card and ask whether anyone "
                   "from the bank contacted you."],
    },
    "upi_fraud": {
        "do": ["Decline the pending collect request in your UPI app.",
               "If you entered your PIN, call 1930 immediately and raise a dispute in the app.",
               "Screenshot the request, including the payee handle, before dismissing it."],
        "never": ["Never enter a UPI PIN to receive money, and never scan a QR code to be paid. "
                  "Both only ever authorise money leaving your account."],
        "verify": ["Ask the sender to transfer the money to you instead. A genuine payer can; "
                   "a scammer will refuse and keep pushing the request."],
    },
    "digital_arrest": {
        "do": ["End the call. Nothing you are told on that call is binding.",
               "Tell one family member right now, out loud. Isolation is the technique being "
               "used on you.",
               "If you have paid, call 1930 and file at cybercrime.gov.in the same day."],
        "never": ["Never stay on a video call under supervision, never pay a 'verification "
                  "deposit' or 'bail', and never send identity documents."],
        "verify": ["No Indian agency arrests, interrogates or fines anyone over a call or "
                   "WhatsApp. Walk into the nearest police station and ask; it costs an hour "
                   "and settles it permanently."],
    },
    "kyc": {
        "do": ["Close the message and open your bank's own app from your phone's app list.",
               "Check for any KYC notice inside the app. If there is none, there is no problem.",
               "Forward the message to your bank's official reporting address, then delete it."],
        "never": ["Never complete KYC through a link, and never send Aadhaar or PAN over chat."],
        "verify": ["Call the number on your card and ask whether your KYC is genuinely pending."],
    },
    "phishing": {
        "do": ["Do not open the link. Reach the service by typing its address yourself or "
               "opening its app.",
               "If you already entered details, change that password now and enable two-factor "
               "authentication.",
               "Report the message to the brand it claims to be from."],
        "never": ["Never log in through a link that arrived in a message."],
        "verify": ["Compare the domain in the link with the one in your browser history or "
                   "your statement. They should match exactly, not merely resemble each other."],
    },
    "loan_app": {
        "do": ["Uninstall the app and revoke its contacts, photos and SMS permissions from "
               "your phone settings.",
               "Check whether the lender is on the RBI's list of registered NBFCs before "
               "borrowing anything.",
               "If they threaten or contact your phone book, that is harassment: report it at "
               "cybercrime.gov.in."],
        "never": ["Never pay a processing fee to receive a loan, and never grant an app access "
                  "to your contacts or gallery."],
        "verify": ["A registered lender will give you a sanction letter, an interest rate and "
                   "a company name you can look up."],
    },
    "job": {
        "do": ["Stop before any payment. Legitimate employers pay you, in one direction only.",
               "Look the company up independently and call its published number.",
               "If you have paid, report at cybercrime.gov.in with the chat and payment proof."],
        "never": ["Never pay a registration, training or 'task unlock' fee, and never deposit "
                  "money to withdraw your earnings."],
        "verify": ["Ask for the offer on company letterhead and for an interview on an official "
                   "company email domain."],
    },
    "lottery": {
        "do": ["Delete it. You cannot win a draw you did not enter.",
               "If you already paid, report at 1930 and keep the payment reference."],
        "never": ["Never pay a fee, tax or clearance charge to release a prize."],
        "verify": ["Ask which entry of yours won, and when you entered. There will be no answer."],
    },
    "parcel": {
        "do": ["Track the parcel using the courier's own app and the tracking number you "
               "already have from the seller.",
               "If a genuine duty is due, it will show inside that app or on the courier's site."],
        "never": ["Never pay customs or redelivery charges through a link in an SMS."],
        "verify": ["Check with the seller whether anything was actually shipped to you."],
    },
    "tech_support": {
        "do": ["Hang up. Uninstall any remote-access app you were asked to install.",
               "Disconnect the device from the internet, then change the passwords of your "
               "email and bank from a different device.",
               "Run your phone or laptop's own security scan."],
        "never": ["Never install AnyDesk, TeamViewer or any screen-sharing app because a caller "
                  "asked you to."],
        "verify": ["Real security alerts appear inside the product, never as an incoming call "
                   "with a number to dial."],
    },
    "investment": {
        "do": ["Stop sending money. Withdraw a test amount; a scam will block or tax it.",
               "Check the adviser's SEBI registration number on the SEBI website.",
               "Leave the group. The other 'members' are usually part of the setup."],
        "never": ["Never trust a guaranteed return, and never invest through a link shared in "
                  "a WhatsApp or Telegram group."],
        "verify": ["Ask for the entity's SEBI or RBI registration and look it up yourself."],
    },
    "romance": {
        "do": ["Pause before any money moves. The relationship is not the test; the request is.",
               "Do a reverse image search of their photographs.",
               "Tell one person you trust what is being asked of you."],
        "never": ["Never send money, gift cards or crypto to someone you have not met in person."],
        "verify": ["Ask for a spontaneous video call. A fabricated identity will always have "
                   "a reason why it is not possible."],
    },
    "charity": {
        "do": ["Donate through the charity's own website, found by searching for it yourself.",
               "Ask for the registration and 80G number before giving."],
        "never": ["Never donate to a personal UPI handle or a phone number sent in a forward."],
        "verify": ["Registered charities are listed on the government's NGO Darpan portal."],
    },
    "fake_store": {
        "do": ["Pay by card or on delivery, never by direct UPI transfer to a person.",
               "Check how old the site is and whether there is a real address and phone number."],
        "never": ["Never pay a 'seller' by UPI for goods on a site you reached through an ad."],
        "verify": ["Search for the store's name with the word 'scam' before paying."],
    },
    "electricity": {
        "do": ["Ignore the message and check your bill in the official electricity board app "
               "or on your printed bill.",
               "Call the number printed on an old bill if you are unsure."],
        "never": ["Never install an app or share a bill photo because of an SMS about "
                  "disconnection."],
        "verify": ["Electricity boards do not send disconnection warnings from personal mobile "
                   "numbers late at night."],
    },
    "sextortion": {
        "do": ["Do not pay. Paying confirms you will pay again.",
               "Block the account, but take screenshots first.",
               "Report at cybercrime.gov.in; there is a dedicated category for this and the "
               "police act on it.",
               "Tell someone you trust. The threat relies on your silence."],
        "never": ["Never pay, and never send more images or get back on a video call."],
        "verify": ["In most cases no recording exists at all, and in the rest, paying has never "
                   "stopped the demands."],
    },
    "none": {
        "do": ["Nothing stands out, but if the message asks you to log in or pay, reach the "
               "service through its own app rather than this message."],
        "never": ["Never enter a password or OTP on a page you arrived at from a link."],
        "verify": ["If it claims to be from an organisation you use, confirm inside their app."],
    },
}

BAND_LEAD = {
    "dangerous": "This has the structure of a scam. Do not act on it.",
    "suspicious": "Parts of this do not add up. Verify through an official channel before "
                  "you respond.",
    "likely_safe": "Nothing here matches a known scam pattern, which is not the same as a "
                   "guarantee.",
}


def guidance(scam_type, band_key):
    play = PLAYBOOK.get(scam_type) or PLAYBOOK["none"]
    out = {
        "lead": BAND_LEAD.get(band_key, BAND_LEAD["suspicious"]),
        "do": list(play["do"]),
        "never": list(play["never"]),
        "verify": list(play["verify"]),
        "report_to": [],
    }
    if band_key in ("dangerous", "suspicious"):
        out["report_to"] = REPORT_CHANNELS if band_key == "dangerous" else REPORT_CHANNELS[:3]
    return out


def safe_reply(scam_type, band_key):
    """A reply the user can send that gives the sender nothing.

    Offered only where replying is reasonable at all. For threats and coercion
    the correct answer is silence, so none is returned.
    """
    if band_key == "likely_safe":
        return None
    if scam_type in ("digital_arrest", "sextortion", "otp_theft"):
        return None
    return ("I will not share any details or make any payment over this channel. "
            "If this is genuine, raise it through my account in your official app and "
            "I will check it there.")
