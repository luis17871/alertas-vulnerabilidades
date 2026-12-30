import os, sys
os.environ["DRY_RUN"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import check_vulns as cv

msgs, ids = cv.detect_vecert({})
assert len(ids) == 3, ids
assert "ALERTA VECERT - ECUADOR" in msgs[0]
assert "NO confirmado" in msgs[0]
# Deduplicacion por ID de publicacion
assert cv.detect_vecert({"vecert_alerted": ids}) == ([], [])
# Filtro Ecuador
assert not cv.vecert_es_ecuador({"institucion": "Municipio de Lima", "resumen": "filtracion"})
assert cv.vecert_es_ecuador({"institucion": "Registro Civil", "resumen": "x"})
# Estado tal como lo marca Vecert
assert "CONFIRMADO" in cv.vecert_estado_es("CONFIRMED BREACH - UNDER INVESTIGATION")
assert "NO confirmado" in cv.vecert_estado_es("ALLEGED / UNCONFIRMED AT SOURCE")
print("Vecert Ecuador: deteccion, deduplicacion, filtro y estado OK")
