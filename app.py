from pathlib import Path
import html
import pandas as pd
import streamlit as st
import plotly.express as px
from detection_engine import load_logs, detect, incident_report

st.set_page_config(page_title='Operation Night Watch', page_icon='🛡️', layout='wide')
st.markdown('''<style>
.stApp {background:#080f1c;color:#e2e8f0} [data-testid="stSidebar"] {background:#101b2c;border-right:1px solid #243449}
.block-container {padding-top:2.5rem;max-width:1600px} h1,h2,h3 {letter-spacing:-.035em}
.nw-card {background:#101c2d;border:1px solid #26374b;border-radius:12px;padding:18px 15px;min-height:112px}
.nw-label {font-size:11px;letter-spacing:1.3px;color:#9caec4;text-transform:uppercase}.nw-value {font-size:32px;font-weight:700;margin-top:8px}
.nw-brand {font-size:23px;font-weight:800;color:#e2e8f0;letter-spacing:-1px}.nw-kicker {font-size:10px;letter-spacing:2px;color:#38bdf8;font-weight:700}
[data-testid="stDataFrame"] {border:1px solid #26374b;border-radius:10px} [data-testid="stVerticalBlockBorderWrapper"] {border-color:#26374b;border-radius:12px}
</style>''', unsafe_allow_html=True)
RULES={'D1':('Brute force','T1110'),'D2':('Password spraying','T1110.003'),'D3':('Likely account compromise','T1078'),'D4':('Impossible travel','T1078'),'D5':('Off-hours privileged access','T1078')}
COLORS={'CRITICAL':'#f87171','HIGH':'#fbbf24','MEDIUM':'#60a5fa'}
with st.sidebar:
    st.markdown('<div class="nw-kicker">SECURITY OPERATIONS</div><div class="nw-brand">◈ NIGHT WATCH</div>',unsafe_allow_html=True)
    st.caption('GDG OAU • Cybersecurity')
    st.divider()
    page=st.radio('Workspace',['Overview','Alert centre','Authentication logs','Incident report','Detection rules'],label_visibility='collapsed')
    st.divider()
    mode=st.radio('Log source',['Demo dataset','Upload synthetic CSV'])
    upload=st.file_uploader('Authentication logs',type=['csv']) if mode!='Demo dataset' else None
    with st.expander('Detection settings'):
        brute=st.slider('Brute force failures',2,50,10)
        bw=st.slider('Brute force window (min)',1,60,5)
        spray=st.slider('Distinct spray targets',2,40,10)
        sw=st.slider('Spray window (min)',1,120,30)
        travel=st.slider('Travel window (min)',1,120,60)
        st.caption('Admin window: 00:00–04:59 UTC')
    st.caption('Synthetic data only • Batch analysis • UTC')
st.markdown('<div class="nw-kicker">OPERATION NIGHT WATCH / ANALYST WORKSPACE</div>',unsafe_allow_html=True)
st.title(page)
st.caption('Authentication threat detection  ·  Educational Mini SOC')
source=Path(__file__).parent/'data'/'auth_log.csv' if mode=='Demo dataset' else upload
if source is None:
    st.info('Upload a synthetic CSV to begin.'); st.stop()
try:
    df=load_logs(source); alerts=detect(df,brute,bw,spray,sw,travel)
except (ValueError,OSError) as exc:
    st.error(f'Unable to analyse logs: {exc}'); st.stop()
alerts=alerts.copy()
alerts['MITRE ATT&CK']=alerts.rule_id.map(lambda r:RULES[r][1])
def chart(fig):
    fig.update_layout(template='plotly_dark',paper_bgcolor='#101c2d',plot_bgcolor='#101c2d',font_color='#b8c8dc',margin=dict(l=12,r=12,t=15,b=12),height=300,legend_title_text='')
    st.plotly_chart(fig,width='stretch',config={'displayModeBar':False})
def metric(label,value,color='#e2e8f0'):
    st.markdown(f'<div class="nw-card"><div class="nw-label">{label}</div><div class="nw-value" style="color:{color}">{value:,}</div></div>',unsafe_allow_html=True)
if page=='Overview':
    st.caption(f'Analysis complete • {mode} • {df.timestamp.min()} to {df.timestamp.max()}')
    for col,(label,value,color) in zip(st.columns(6), [('Events',len(df),'#e2e8f0'),('Accounts',df.user.nunique(),'#e2e8f0'),('Alerts',len(alerts),'#38bdf8'),('Critical',sum(alerts.severity=='CRITICAL'),COLORS['CRITICAL']),('High',sum(alerts.severity=='HIGH'),COLORS['HIGH']),('Medium',sum(alerts.severity=='MEDIUM'),COLORS['MEDIUM'])]):
        with col: metric(label,value,color)
    st.write('')
    a,b=st.columns([2,1])
    with a, st.container(border=True):
        st.subheader('Authentication activity')
        activity=df.groupby([df.timestamp.dt.floor('h'),'event']).size().rename('count').reset_index()
        chart(px.line(activity,x='timestamp',y='count',color='event',color_discrete_map={'LOGIN_SUCCESS':'#38bdf8','LOGIN_FAILED':'#f87171'},labels={'timestamp':'UTC','count':'Events'}))
    with b, st.container(border=True):
        st.subheader('Severity distribution')
        if alerts.empty: st.info('No alerts detected.')
        else: chart(px.pie(alerts,names='severity',hole=.7,color='severity',color_discrete_map=COLORS))
    a,b=st.columns([1,2])
    with a, st.container(border=True):
        st.subheader('Detection coverage')
        counts=alerts.rule_id.value_counts().reindex(RULES,fill_value=0).rename_axis('rule').reset_index(name='alerts')
        chart(px.bar(counts,x='alerts',y='rule',orientation='h',color_discrete_sequence=['#38bdf8']))
    with b, st.container(border=True):
        st.subheader('Threat timeline')
        if alerts.empty: st.info('No suspicious activity detected.')
        else: chart(px.scatter(alerts,x='timestamp',y='rule_id',color='severity',color_discrete_map=COLORS,hover_data=['attack','user','ip']).update_traces(marker_size=13))
    st.subheader('Priority alerts')
    st.dataframe(alerts[['alert_id','attack','severity','user','ip','timestamp']],hide_index=True,width='stretch')
elif page=='Alert centre':
    a,b,c=st.columns(3)
    severity=a.multiselect('Severity',list(COLORS),default=list(COLORS))
    rules=b.multiselect('Detection rule',list(RULES),default=list(RULES))
    query=c.text_input('Search account or IP')
    filtered=alerts[alerts.severity.isin(severity)&alerts.rule_id.isin(rules)]
    if query: filtered=filtered[filtered.user.str.contains(query,case=False,regex=False,na=False)|filtered.ip.str.contains(query,case=False,regex=False,na=False)]
    st.caption(f'{len(filtered)} matching alerts')
    st.dataframe(filtered,hide_index=True,width='stretch')
    if not filtered.empty:
        selected=st.selectbox('Investigate alert',filtered.alert_id.tolist())
        alert=filtered[filtered.alert_id==selected].iloc[0]
        with st.container(border=True):
            st.subheader(f'{alert.alert_id} — {alert.attack}')
            st.write(f'{alert.severity} • {alert["MITRE ATT&CK"]} • {alert.timestamp}')
            st.write(alert.details)
            st.caption('Related authentication events from the flagged IP or account (latest 200)')
            st.dataframe(df[(df.ip==alert.ip)|(df.user==alert.user)].tail(200),hide_index=True,width='stretch')
    st.download_button('Export filtered alerts',filtered.to_csv(index=False),'security_alerts.csv','text/csv')
elif page=='Authentication logs':
    a,b=st.columns(2)
    q=a.text_input('Search user or IP'); events=b.multiselect('Event type',df.event.unique().tolist(),default=df.event.unique().tolist())
    view=df[df.event.isin(events)]
    if q: view=view[view.user.str.contains(q,case=False,regex=False,na=False)|view.ip.str.contains(q,case=False,regex=False,na=False)]
    st.caption(f'{len(view):,} matching events'); st.dataframe(view,hide_index=True,width='stretch')
elif page=='Incident report':
    report=incident_report(df,alerts)
    st.download_button('Download incident report',report,'incident_report.txt','text/plain',type='primary')
    st.code(report,language=None)
else:
    st.caption('Rule catalogue • Adjust thresholds in the sidebar. City-based travel is a simplified heuristic.')
    descriptions=[f'{brute} failures / {bw} minutes per IP and user',f'{spray} distinct users / {sw} minutes per IP','Success after qualifying failures from the same IP and user',f'Different cities within {travel} minutes','Successful admin login from 00:00 to 04:59 UTC']
    for (rid,(name,tech)),desc in zip(RULES.items(),descriptions):
        with st.container(border=True):
            st.subheader(f'{rid} — {name}'); st.write(desc); st.caption(f'MITRE ATT&CK: {tech} • {sum(alerts.rule_id==rid)} alerts')
st.divider(); st.caption('Operation Night Watch • Educational prototype • Alerts are indicators, not confirmed incidents. No automatic remediation.')