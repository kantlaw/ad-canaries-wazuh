# Canarios de Active Directory detectados con Wazuh

Detección de reconocimiento (enumeración) de Active Directory con **objetos señuelo** desplegados con [AD-Canaries](https://github.com/AirbusProtect/AD-Canaries) y correlacionados en **Wazuh**, con la regla equivalente en **Sigma** y **Splunk SPL**.

Con **5 objetos señuelo** se detectaron **7 de 11 técnicas** de enumeración probadas, con atribución completa (usuario, sesión e IP de origen) y **~1 segundo** entre la ejecución de la herramienta y la lectura del canario.

![Línea de tiempo](docs/img/02_linea_de_tiempo.png)

## Cómo funciona

Un canario es un objeto falso de AD que ningún usuario legítimo necesita leer.

- **Oculto:** su DACL tiene un *Deny GenericAll* a Everyone, así que no aparece en las enumeraciones.
- **Auditado:** su SACL audita *ReadProperty*. Cada intento de lectura falla y genera el **evento 4662** en el controlador de dominio, con el GUID del objeto.

Requisitos de auditoría (GPO *Default Domain Controllers Policy* → Advanced Audit Policy):

| Subcategoría | Valor | Para qué |
|---|---|---|
| Directory Service Access | Failure | 4662 al tocar un canario |
| Logon | Success and Failure | 4624 con la IP de origen |
| Force audit policy subcategory settings | Enabled | Que la política básica no pise la avanzada |

## Detección en Wazuh

Los GUID de los canarios van en una lista CDB (`wazuh/lists/ad-canaries`) y las reglas en `wazuh/local_rules.xml`.

| Regla | Nivel | Qué detecta |
|---|---|---|
| 100500 | 10 | 4662 sobre un GUID de la lista: canario leído |
| 100501 | 14 | 3 lecturas en la misma sesión (SubjectLogonId) en 60 s: enumeración |
| 100502 | 0 | Exclusión acotada de la cuenta que despliega |
| 100503 | 3 | Rescata el 4624 de red que la regla nativa 92651 deja en nivel 0: IP de origen |
| 100504 | 12 | 3 lecturas del mismo usuario en 120 s, aunque sean sesiones distintas |
| 100505 | 3 | Ruido de la cuenta de equipo del DC: se rebaja, no se excluye |

**Atribución:** el 4662 trae el *SubjectLogonId*; el 4624 con el mismo Logon ID trae la IP. Las dos alertas comparten la sesión.

![Alertas en Wazuh](docs/img/01_wazuh_alertas.png)

## Sigma y Splunk

- `sigma/ad_canary_access.yml`: regla de detección + correlación `event_count` por `SubjectLogonId` (≥3 en 60 s).
- `splunk/ad_canary.spl`: conversión con `sigma convert -t splunk -p splunk_windows`.
- En el laboratorio, `sigma check` devolvió 0 errores (sigma-cli 4.1.0).

## Resultados (matriz de 11 técnicas)

| Resultado | Técnicas |
|---|---|
| **Detectadas (7)** | AdFind, SharpHound, ADRecon, PywerView, PywerView AS-REP/adminCount, Rubeus, `net user /domain` |
| **Sin señal (3)** | Consulta por nombre exacto (no toca los canarios); Certipy/Certify (leen la partición Configuration); enumeración de GPO (lee `groupPolicyContainer`) |
| **Excluida (1)** | Cuenta administradora de despliegue |

## Línea de tiempo de un caso

| Hora | Evento | Se une al siguiente por |
|---|---|---|
| 21:07:50.622 | Sysmon 1 (WS01): se crea `AdFind.exe`, PID 9860 | PID |
| 21:07:50.678 | Sysmon 3 (WS01): PID 9860 → DC01:389, puerto origen 58717 | Puerto |
| 21:07:50.669 | 4624 (DC01): logon de red desde :58717, Logon ID 0x259554 | Logon ID |
| 21:07:51.693 | 4662 ×5 (DC01): ese Logon ID lee los 5 canarios | — |

![Sysmon 1 y 3](docs/img/03_sysmon1_y_3.png)

## Hallazgos

- **Punto ciego en Sysmon:** con la configuración base de SwiftOnSecurity no se registraba la conexión LDAP de AdFind. El DC resolvía también a una IPv6 de enlace local (`fe80::`), que la configuración excluye, y la carpeta de herramientas no estaba incluida. Ajuste en `sysmon/networkconnect-include.xml`. Los canarios detectaron igual, porque el 4662 se genera en el DC.
- **Riesgo en el retiro del script:** el `-Revert` cambia el dueño de cada objeto antes de borrarlo y no tiene manejo de errores; si un borrado falla, el objeto puede quedar con un dueño indebido. Verifique el retiro en ADUC.
- **Ruido conocido:** la cuenta de equipo del DC lee objetos por sí sola; se rebaja a nivel 3 en lugar de excluirla, porque un atacante con SYSTEM en el DC aparecería con esa cuenta.

![Retiro](docs/img/04_revert.png)

## Uso

1. Revise el script de AD-Canaries antes de ejecutarlo y verifique su hash.
2. Configure la auditoría por GPO y verifique con `auditpol /get`.
3. Despliegue los canarios con `ADCanaries.ps1 -Deploy -Config canaries.json` y obtenga sus GUID.
4. Cargue los GUID en `wazuh/lists/ad-canaries` y en la regla Sigma.
5. Copie `local_rules.xml`, registre la lista en `ossec.conf` y reinicie el manager.
6. Pruebe con una enumeración autorizada y verifique las alertas.
7. Retire con `ADCanaries.ps1 -Revert -Config canaries.json` y confirme en ADUC.

Los GUID de este repositorio son de ejemplo. El script de AD-Canaries no se redistribuye aquí: use el [repositorio original](https://github.com/AirbusProtect/AD-Canaries).

## Créditos

Proyecto de fin de curso de Ciberseguridad.

Basado en la investigación de Airbus Protect, *Active Directory: A canary under your hat*.

> Todo se realizó en un laboratorio aislado. Despliegue canarios y ejecute herramientas de enumeración solo en entornos donde tenga autorización por escrito.
