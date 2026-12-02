-- Allow sender_verification as a distinct automated reply_class alongside
-- auto_reply and out_of_office so anti-spam challenge-response gateways
-- (Mailinblack, Altospam, Boxbe, etc.) never count as human replies.
ALTER TABLE campaign_contact_progress
    DROP CONSTRAINT IF EXISTS campaign_contact_progress_reply_class_chk;

ALTER TABLE campaign_contact_progress
    ADD CONSTRAINT campaign_contact_progress_reply_class_chk
    CHECK (reply_class IN ('', 'positive', 'negative', 'neutral', 'auto_reply', 'out_of_office', 'sender_verification', 'unsubscribe', 'unknown')) NOT VALID;
