-- Default E2EE device admission mode to 'auto' so members can use encrypted
-- servers seamlessly on any device unless an owner opts into manual approval.
UPDATE guilds SET e2ee_admission_mode = 'auto';

UPDATE e2ee_admission_requests
SET status = 'admitted',
    decided_by = (SELECT owner_id FROM guilds WHERE guilds.id = e2ee_admission_requests.guild_id),
    updated_at = strftime('%s', 'now')
WHERE status = 'pending';
