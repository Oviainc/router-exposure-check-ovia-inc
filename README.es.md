# Router Exposure Check, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador de exposición de routers y dispositivos embebidos, construido por OVIA a partir de la vigilancia de CVE: un solo barrido sobre un inventario de dispositivos suministrado por el operador que cubre dos divulgaciones de diciembre de 2026, las evasiones de autenticación de MediaTek mt_wifi y Dropbear CVE-2026-146431. El verificador nunca sondea un dispositivo; los veredictos vienen de los campos de marca, modelo, firmware, controlador, versión y biblioteca que suministra el operador.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia para infraestructuras, con compilaciones actualizadas y clasificación en toda una infraestructura, es la capa de pago que se encuentra detrás.

## Historia

El 12 de diciembre de 2026 las fallas de MediaTek mt_wifi se divulgaron sin coordinación en oss-security: evasiones de autenticación WPA2 y WPA3, recuperación pasiva de clave de sesión WPA3, inyección de tramas no autenticada y denegación de servicio previa a la autenticación en el controlador de punto de acceso propietario incluido en el firmware de fábrica. El mismo mes, Dropbear CVE-2026-146431 puso en riesgo las claves de host ECDSA mediante fuga de tiempo de nonce en libtomcrypt, con compilaciones enlazadas a una biblioteca del sistema sin parchear que siguen vulnerables bajo un número de versión parcheado. El verificador se construyó en diciembre de 2026 para responder a la exposición de ambos casos solo desde los hechos del inventario, probando el estado de la biblioteca enlazada en lugar de la cadena de versión. UNKNOWN nunca cuenta como un aprobado.

# Verificación de exposición de routers y dispositivos embebidos

Copyright (c) 2026 OVIA. Todos los derechos reservados.
Desarrollado y propiedad de OVIA. OVIA conserva todos los derechos de licencia.

Un solo barrido sobre un inventario de dispositivos suministrado por el operador que cubre dos divulgaciones de diciembre de 2026. La herramienta nunca sondea un dispositivo; los veredictos vienen de los campos de marca, modelo, firmware, controlador, versión y biblioteca que suministra el operador.

## Ejecución

```
python3 router_exposure_check.py --inventory devices.json
python3 router_exposure_check.py --inventory devices.csv --json
```

Códigos de salida: 1 cuando algún veredicto de dispositivo es EXPOSED o STILL EXPOSED, 0 en caso contrario, 2 en errores de uso o de lectura.

## Parte (a): MediaTek mt_wifi

Divulgado sin coordinación en oss-security, el 12 de diciembre de 2026 (Mohammed al-Ramadany): evasión de autenticación WPA2/WPA3 por dos vías, recuperación pasiva de clave de sesión WPA3 (un LFSR de 32 bits; buscar todos los estados toma unos 10 segundos y da la PMK de un inicio de sesión WPA3 capturado), inyección de tramas no autenticada, evasiones de PMF, y denegación de servicio previa a la autenticación. mt_wifi es el controlador de punto de acceso propietario de MediaTek en el firmware de fábrica de GL.iNet, ASUS, Xiaomi, TP-Link, Cudy y otros; el controlador abierto mt76 es una base de código distinta. En las imágenes de firmware que examinó el investigador, ninguna corrige los problemas centrales, y el remedio impreso en la divulgación es OpenWrt sobre mt76 en lugar de esperar el firmware del proveedor.

Veredictos: **EXPOSED** (mt_wifi), **NOT AFFECTED VIA THIS DRIVER** (mt76), **UNKNOWN** (controlador no registrado o fuera de la pareja).

## Parte (b): Dropbear CVE-2026-146431

La firma ECDSA en libtomcrypt fuga el tiempo del nonce por la red; suficientes firmas recogidas recuperan la clave privada (unas 1.300 a 2.000 conexiones en un dispositivo de 32 bits con una clave de host P-256, según la tabla CHANGES de Dropbear). CVSS 8.7 por el vector citado en el rastreador de Ubuntu; NVD no llevaba puntuación propia en el momento de la verificación. Afectado: Dropbear 2013.62 a 2026.94 firmando con claves ECDSA; Ed25519 y RSA no están afectados. Corregido en 2026.95, con la mayoría de la corrección dentro de libtomcrypt: las compilaciones enlazadas a un libtomcrypt del sistema sin parchear siguen vulnerables bajo un número de versión parcheado, así que el verificador prueba el estado de la biblioteca enlazada, nunca la cadena de versión sola.

Veredictos: **EXPOSED** (antes de 2026.95 con ECDSA en juego), **STILL EXPOSED** (2026.95 o posterior sobre un libtomcrypt del sistema sin parchear), **PATCHED** (biblioteca corregida integrada), **PATCHED-PER-DISTRO** (biblioteca del sistema registrada como parcheada), **NOT AFFECTED VIA THIS PATH** (sin claves ECDSA), **NOT PRESENT**, **UNKNOWN** (enlace o versión no registrados, nunca un aprobado).

## Límites

Los veredictos cubren los dispositivos y campos suministrados. La afirmación de ausencia de corrección de mt_wifi se limita a las imágenes de firmware que examinó el investigador. No se conoce explotación de CVE-2026-146431 en el registro CVE.

## Licencia

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
