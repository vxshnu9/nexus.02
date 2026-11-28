"""Initial NEXUS schema baseline."""
from alembic import op
import sqlalchemy as sa
revision='0001_initial'
down_revision=None
branch_labels=None
depends_on=None
def upgrade():
    op.create_table('url_scans',sa.Column('id',sa.Integer,primary_key=True),sa.Column('url',sa.Text,nullable=False),sa.Column('hostname',sa.Text),sa.Column('risk_score',sa.Integer),sa.Column('risk_category',sa.Text),sa.Column('result_json',sa.Text,nullable=False),sa.Column('created_at',sa.Text,server_default=sa.text('CURRENT_TIMESTAMP')))
    op.create_table('code_scans',sa.Column('id',sa.Integer,primary_key=True),sa.Column('filename',sa.Text),sa.Column('findings_json',sa.Text),sa.Column('created_at',sa.Text,server_default=sa.text('CURRENT_TIMESTAMP')))
    op.create_table('events',sa.Column('id',sa.Integer,primary_key=True),sa.Column('kind',sa.Text),sa.Column('severity',sa.Text),sa.Column('title',sa.Text),sa.Column('detail_json',sa.Text),sa.Column('created_at',sa.Text,server_default=sa.text('CURRENT_TIMESTAMP')))
    op.create_table('feedback',sa.Column('id',sa.Integer,primary_key=True),sa.Column('event_id',sa.Integer),sa.Column('verdict',sa.Text,nullable=False),sa.Column('note',sa.Text,server_default=''),sa.Column('created_at',sa.Text,server_default=sa.text('CURRENT_TIMESTAMP')))
    op.create_table('rules',sa.Column('id',sa.Integer,primary_key=True),sa.Column('version',sa.Integer,nullable=False),sa.Column('rule_id',sa.Text,nullable=False),sa.Column('proposal_json',sa.Text,nullable=False),sa.Column('status',sa.Text,server_default='proposed'),sa.Column('created_at',sa.Text,server_default=sa.text('CURRENT_TIMESTAMP')),sa.Column('reviewed_at',sa.Text))
    op.create_table('settings',sa.Column('key',sa.Text,primary_key=True),sa.Column('value',sa.Text,nullable=False))
    op.create_table('extension_heartbeat',sa.Column('id',sa.Integer,primary_key=True),sa.Column('last_seen',sa.Text),sa.Column('browser',sa.Text),sa.CheckConstraint('id = 1'))
def downgrade():
    for name in ('extension_heartbeat','settings','rules','feedback','events','code_scans','url_scans'): op.drop_table(name)
