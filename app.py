# ==============================================================================
# PROYECTO: Phishing Risk Analyzer
# AUTORA: Angela Marcela Esquivel Garcia | Fraud & Risk Specialist
#LINKEDIN: https://www.linkedin.com/in/angela-esquivel/
# LICENCIA: MIT License (2026)
# ==============================================================================

import streamlit as st
import re
from PIL import Image
import easyocr
import numpy as np

# Configuración de página
st.set_page_config(
    page_title="Phishing Risk Analyzer | Fraud Intelligence", 
    page_icon="🛡️", 
    layout="centered"
)

# Estilos CSS con pie de página personalizado
st.markdown("""
<style>
    .main-header { font-size: 2.2rem; font-weight: 700; color: #1E293B; margin-bottom: 0px; }
    .sub-header { font-size: 1rem; color: #64748B; margin-bottom: 20px; }
    .badge-high { background-color: #FEF2F2; color: #991B1B; border: 1px solid #FCA5A5; padding: 4px 12px; border-radius: 20px; font-weight: 600; font-size: 0.9rem; }
    .badge-mid { background-color: #FEFCE8; color: #854D0E; border: 1px solid #FDE047; padding: 4px 12px; border-radius: 20px; font-weight: 600; font-size: 0.9rem; }
    .badge-low { background-color: #F0FDF4; color: #166534; border: 1px solid #86EFAC; padding: 4px 12px; border-radius: 20px; font-weight: 600; font-size: 0.9rem; }
    .author-footer {
        text-align: center;
        color: #64748B;
        font-size: 0.85rem;
        margin-top: 50px;
        padding-top: 15px;
        border-top: 1px solid #E2E8F0;
    }
</style>
""", unsafe_allow_html=True)

# Encabezado principal
st.markdown('<div class="main-header">🛡️ Phishing Risk Analyzer Por Angela Esquivel </div>', unsafe_allow_html=True)
st.markdown('<div class="sub-header">Motor de Evaluación Heurística Multilingüe & Inteligencia de Fraude Digital</div>', unsafe_allow_html=True)

@st.cache_resource
def cargar_ocr():
    return easyocr.Reader(['es', 'en'], gpu=False)

reader = cargar_ocr()

tab_foto, tab_texto = st.tabs(["📸 Captura de Pantalla (OCR)", "📝 Análisis de Texto Directo"])
texto_para_analizar = ""

with tab_foto:
    imagen_subida = st.file_uploader("Adjunta la imagen del SMS o correo a evaluar:", type=["png", "jpg", "jpeg"])
    if imagen_subida is not None:
        image = Image.open(imagen_subida)
        st.image(image, caption="Vista previa de la evidencia", use_container_width=True)
        with st.spinner("Procesando OCR (ES/EN) y extrayendo patrones..."):
            img_np = np.array(image)
            resultado_ocr = reader.readtext(img_np, detail=0)
            texto_para_analizar = " ".join(resultado_ocr)
            st.success("Texto extraído con éxito para evaluación.")

with tab_texto:
    texto_manual = st.text_area("Cuerpo del mensaje o SMS:", value="", height=130, placeholder="Pega el mensaje sospechoso aquí...")
    if not texto_para_analizar and texto_manual:
        texto_para_analizar = texto_manual

def analizar_mensaje_avanzado(texto):
    if not texto.strip():
        return None

    score = 0
    hallazgos = []
    t = texto.lower()

    # VECTORES DE RED
    if re.search(r'http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', t) or re.search(r':\d{4,5}', t):
        score += 40
        hallazgos.append(("Vector IP / Puerto No Estándar", "Direccionamiento directo a direcciones IP de servidor o puertos no convencionales."))

    elif re.search(r'\.(info|site|top|xyz|link|work|club|online)\b', t) or re.search(r'(is\.gd|cutt\.ly|tinyurl|svc-|link\.tree|rb\.gy|ln\.run|bit\.ly|t\.co|abit\.ly)', t):
        score += 35
        hallazgos.append(("Dominio de Alto Riesgo / Acortador Mimético", "Uso de TLDs de bajo costo (.info, .top) o acortadores alterados (ej. abit.ly) para ocultar el destino."))

    # VECTORES COGNITIVOS Y DE INGENIERÍA SOCIAL
    caracteres_no_ascii = re.findall(r'[^\x00-\x7F]', texto)
    caracteres_sospechosos = [c for c in caracteres_no_ascii if c not in 'áéíóúñÁÉÍÓÚÑ¿¡']
    if caracteres_sospechosos:
        score += 30
        hallazgos.append(("Ofuscación de Texto / Homóglifos", f"Uso de caracteres anómalos ({set(caracteres_sospechosos)}) para evadir filtros."))

    if any(re.search(p, t) for p in [r"llave", r"bre-b", r"breb", r"reversada", r"transfiya", r"aceptalos"]):
        score += 35
        hallazgos.append(("Suplantación de Sistema de Pagos (Bre-B / Llave)", "Falsa notificación de transferencia con amenaza de reversión inmediata para forzar un clic impulsivo."))

    if any(re.search(p, t) for p in [r"remesa", r"se recibio", r"se ha recibido", r"bono", r"premio", r"ganaste", r"received", r"deposit"]):
        score += 35
        hallazgos.append(("Cebo Financiero / Falso Depósito", "Notificación no solicitada sobre ingreso de fondos para tentar a la víctima."))

    if any(re.search(p, t) for p in [r"introduce 1", r"responde 1", r"darte de baja", r"para cancelar responda"]):
        score += 25
        hallazgos.append(("Trampa de Confirmación de Línea", "Solicitud de interacción (ej. 'Introduce 1') diseñada para validar la actividad del número."))

    if any(re.search(p, t) for p in [r"fedex", r"dhl", r"usps", r"ups", r"aduana", r"paquete", r"package", r"delivery", r"tracking"]):
        score += 30
        hallazgos.append(("Suplantación de Servicio de Logística", "Uso de marcas de mensajería para simular una entrega retenida."))

    # DETERMINACIÓN DE TIPOLOGÍA
    tipologia = "Vector Genérico de Ingeniería Social"
    if any(k in t for k in ["llave", "bre-b", "breb", "reversada"]):
        tipologia = "Smishing - Immediate Payment Spoofing (Falsa Transferencia Bre-B)"
    elif any(k in t for k in ["fedex", "dhl", "ups", "usps", "paquete", "package", "delivery", "tracking"]):
        tipologia = "Smishing - Package / Logistics Spoofing (Falso Paquete)"
    elif any(k in t for k in ["remesa", "recibio", "pesos", "deposit"]):
        tipologia = "Smishing - Remittance / Fake Deposit Fraud"

    if len(hallazgos) >= 2:
        score = max(score, 85)

    score = min(score, 100)
    return score, hallazgos, tipologia

st.markdown("---")
if st.button("Ejecutar Análisis de Riesgo 🔍", type="primary", use_container_width=True):
    res = analizar_mensaje_avanzado(texto_para_analizar)
    if res is None:
        st.warning("⚠️ Ingrese un texto o cargue una captura de pantalla antes de analizar.")
    else:
        score, hallazgos, tipologia = res
        
        st.subheader("📊 Diagnóstico del Análisis")
        col1, col2 = st.columns([1, 2])
        
        with col1:
            st.metric(label="Índice de Amenaza", value=f"{score}/100")
            if score >= 65:
                st.markdown('<span class="badge-high">Riesgo Alto / Crítico</span>', unsafe_allow_html=True)
            elif 30 <= score < 65:
                st.markdown('<span class="badge-mid">Riesgo Moderado</span>', unsafe_allow_html=True)
            else:
                st.markdown('<span class="badge-low">Riesgo Bajo / Nominal</span>', unsafe_allow_html=True)

        with col2:
            st.write(f"**Tipología Detectada:** `{tipologia}`")
            st.progress(score / 100)
            if score >= 65:
                st.error("Acción recomendada: **Bloquear remitente**. No hacer clic ni responder.")
            else:
                st.info("Acción recomendada: Verificar en la entidad oficial.")

        st.markdown("---")
        st.subheader("🚨 Vectores & Señales Heurísticas Detectadas")

        if hallazgos:
            for titulo, desc in hallazgos:
                with st.expander(f"🔴 {titulo}", expanded=True):
                    st.write(desc)
        else:
            st.success("✅ No se identificaron patrones heurísticos sospechosos en la muestra.")

# Pie de página con créditos de autoría
st.markdown("""
<div class="author-footer">
    Desarrollado por <b>Angela Marcela Esquivel Garcia</b> | Fraud & Risk Specialist<br>
    <i>Phishing Risk Analyzer v1.2 © 2026</i>
</div>
""", unsafe_allow_html=True)
