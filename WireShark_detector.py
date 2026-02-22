import subprocess as sp
import streamlit as st
import json
import pandas as pd
import plotly.graph_objects as go

IA_BASE_URL = "https://api.groq.com/openai/v1"
IA_MODEL = "llama-3.3-70b-versatile"
DEFAULT_DURATION = 10

def get_interfaces():
    try:
        result = sp.run(['tshark', '-D'], capture_output=True, text=True)
        interfaces = []
        for line in result.stdout.splitlines():
            if line.strip():
                parts = line.split('. ', 1)
                if len(parts) == 2:
                    idx = parts[0].strip()
                    name = parts[1].strip()
                    interfaces.append({'id': idx, 'display': f"{idx} - {name}"})
        return interfaces
    except Exception:
        return []

def capture_packets(interface, duration):
    try:
        cmd = [
            'tshark', '-i', str(interface), '-a', f'duration:{duration}', 
            '-T', 'json', 
            '-e', 'frame.time', '-e', 'eth.src', '-e', 'eth.dst', '-e', 'frame.len'
        ]
        result_cmd = sp.run(cmd, capture_output=True, text=True)
        
        if not result_cmd.stdout.strip():
            return []
            
        raw_data = json.loads(result_cmd.stdout)
        processed_data = []
        
        for packet in raw_data:
            layers = packet.get('_source', {}).get('layers', {})
            if not layers:
                continue
                
            time_str = layers.get('frame.time', [''])[0]
            eth_src = layers.get('eth.src', ['Desconhecido'])[0]
            eth_dst = layers.get('eth.dst', ['Desconhecido'])[0]
            frame_len = int(layers.get('frame.len', ['0'])[0])
            
            processed_data.append({
                'timestamp': time_str,
                'origem': eth_src,
                'destino': eth_dst,
                'tamanho': frame_len
            })
            
        return processed_data
    except Exception as e:
        st.error(f"Erro na captura: {e}")
        return []

def plot_traffic(df):
    df['time'] = pd.to_datetime(df['timestamp'])
    df_grouped = df.groupby(df['time'].dt.floor('s'))['tamanho'].sum().reset_index()
    
    fig = go.Figure(data=[go.Scatter(
        x=df_grouped['time'], y=df_grouped['tamanho'],
        mode='lines+markers', line=dict(color='blue', width=2)
    )])
    fig.update_layout(title='Volume de Tráfego (Bytes / Segundo)', height=400)
    return fig

def plot_mac_pie(df, column, title):
    counts = df[column].value_counts().head(10)
    fig = go.Figure(data=[go.Pie(labels=counts.index, values=counts.values)])
    fig.update_layout(title=title, height=350)
    return fig

def ia_prompt(df_resumo, user_api_key):
    try:
        from openai import OpenAI
        client = OpenAI(api_key=user_api_key, base_url=IA_BASE_URL)
        
        prompt = f"""
        Analise tecnicamente este resumo de tráfego de camada de enlace (Ethernet/Wi-Fi):
        Total de pacotes: {df_resumo['total_pacotes']}
        Top 3 Origens (MAC): {df_resumo['top_origens']}
        Top 3 Destinos (MAC): {df_resumo['top_destinos']}
        Tamanho médio do quadro: {df_resumo['tamanho_medio']:.1f} bytes.
        Identifique possíveis anomalias, padrões comuns e explique o comportamento da rede com base nestes dados.
        """
        
        response = client.chat.completions.create(
            model=IA_MODEL,
            messages=[{"role": "user", "content": prompt}],
            stream=False
        )
        return response.choices[0].message.content     
    except Exception as e:
        return f"Erro na análise: {str(e)}"

def dashboard():
    st.set_page_config(page_title="Wireshark+IA", layout="wide")
    st.title("Analisador de Tráfego de Enlace com IA")
    
    st.sidebar.header("Configurações")
    
    interfaces = get_interfaces()
    if interfaces:
        interface_options = {iface['display']: iface['id'] for iface in interfaces}
        selected_display = st.sidebar.selectbox("Interface de Rede", list(interface_options.keys()))
        interface_input = interface_options[selected_display]
    else:
        interface_input = st.sidebar.text_input("Interface de Rede", value="1")
        
    duration_input = st.sidebar.number_input("Duração da Captura (segundos)", min_value=5, max_value=120, value=DEFAULT_DURATION)
    
    if 'dados_captura' not in st.session_state:
        st.session_state.dados_captura = []
        
    if st.sidebar.button("Iniciar Captura", type="primary"):
        with st.spinner(f"Capturando pacotes na interface {interface_input} por {duration_input}s..."):
            st.session_state.dados_captura = capture_packets(interface_input, duration_input)
        st.rerun()
        
    if st.session_state.dados_captura:
        df = pd.DataFrame(st.session_state.dados_captura)
        
        col1, col2, col3 = st.columns(3)
        col1.metric("Total de Pacotes", len(df))
        col2.metric("Total de Bytes", df['tamanho'].sum())
        col3.metric("MACs Distintos (Origem)", df['origem'].nunique())
        
        st.plotly_chart(plot_traffic(df), use_container_width=True)
        
        col_a, col_b = st.columns(2)
        with col_a:
            st.plotly_chart(plot_mac_pie(df, 'origem', 'Top MACs de Origem'), use_container_width=True)
        with col_b:
            st.plotly_chart(plot_mac_pie(df, 'destino', 'Top MACs de Destino'), use_container_width=True)
            
        st.markdown("---")
        st.subheader("Análise com Inteligência Artificial")
        
        if 'user_api_key' not in st.session_state:
            st.session_state.user_api_key = ""

        api_key_input = st.text_input("Insira sua API Key (Groq/OpenAI):", type="password", value=st.session_state.user_api_key)
        if api_key_input:
            st.session_state.user_api_key = api_key_input
            
        if st.button("Analisar Tráfego com IA", type="primary", use_container_width=True):
            if not st.session_state.user_api_key:
                st.error("Insira a API Key.")
            else:
                resumo = {
                    'total_pacotes': len(df),
                    'top_origens': df['origem'].value_counts().head(3).to_dict(),
                    'top_destinos': df['destino'].value_counts().head(3).to_dict(),
                    'tamanho_medio': df['tamanho'].mean()
                }
                with st.spinner("IA avaliando o tráfego da rede..."):
                    analise = ia_prompt(resumo, st.session_state.user_api_key)
                    st.info(analise)

if __name__ == "__main__":
    dashboard()