import { useEffect, useRef } from 'react'
import L from 'leaflet'
import 'leaflet/dist/leaflet.css'

export function GeoMap({ points, height = 380, focusPoint }: { points: any[]; height?: number; focusPoint?: any }) {
  const el = useRef<HTMLDivElement>(null)
  const mapRef = useRef<L.Map | null>(null)
  const markersRef = useRef<L.LayerGroup | null>(null)

  useEffect(() => {
    if (!el.current) return
    const map = L.map(el.current, {
      scrollWheelZoom: false,
      worldCopyJump: true,
      preferCanvas: true,
      fadeAnimation: true,
      zoomAnimation: true,
    }).setView([20, 10], 2)
    mapRef.current = map
    markersRef.current = L.layerGroup().addTo(map)
    L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}', {
      attribution: 'Tiles © Esri — Sources: Esri, HERE, Garmin, USGS, Intermap, INCREMENT P, NRCan, Esri Japan, METI, Esri China (Hong Kong), Esri Korea, Esri (Thailand), NGCC, © OpenStreetMap contributors, and the GIS User Community',
      maxZoom: 19,
      updateWhenIdle: true,
      updateWhenZooming: false,
      keepBuffer: 2,
    }).addTo(map)
    const resizeMap = () => map.invalidateSize({ pan: false })
    const frame = requestAnimationFrame(resizeMap)
    const observer = new ResizeObserver(resizeMap)
    observer.observe(el.current)

    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
      map.remove()
      mapRef.current = null
      markersRef.current = null
    }
  }, [])

  useEffect(() => {
    const map = mapRef.current
    const markers = markersRef.current
    if (!map || !markers) return

    markers.clearLayers()
    const selected = focusPoint?.status === 'ok' && focusPoint.lat != null && focusPoint.lon != null ? focusPoint : null
    const visible = selected ? [...points.filter((point) => point.ip !== selected.ip), selected] : points
    const locations = visible.filter((point) => point.status === 'ok' && point.lat != null && point.lon != null)
    const color = (point: any) => point.reputation?.reputation === 'malicious'
      ? '#C6473F'
      : point.reputation?.reputation === 'suspicious'
        ? '#D1980B'
        : '#5A8CBD'

    locations.forEach((point) => {
      const focused = selected?.ip === point.ip
      const popup = document.createElement('div')
      const addText = (tag: string, text: string) => {
        const element = document.createElement(tag)
        element.textContent = text
        popup.append(element)
      }
      addText('b', point.ip)
      addText('div', [point.city, point.region, point.country].filter(Boolean).join(', '))
      if (point.isp) addText('div', point.isp)
      addText('i', 'Approximate location')

      const marker = L.circleMarker([point.lat, point.lon], {
        radius: focused ? 12 : 9,
        color: focused ? '#fff' : color(point),
        fillColor: color(point),
        fillOpacity: focused ? 0.9 : 0.55,
        weight: focused ? 4 : 2,
      }).bindPopup(popup).addTo(markers)
      if (focused) marker.openPopup()
    })

    if (selected) map.flyTo([selected.lat, selected.lon], 6, { duration: 0.8, easeLinearity: 0.25 })
    else if (locations.length) {
      map.fitBounds(L.latLngBounds(locations.map((point) => [point.lat, point.lon] as [number, number])), {
        padding: [40, 40],
        maxZoom: 6,
        animate: true,
        duration: 0.6,
        easeLinearity: 0.25,
      })
    } else {
      map.setView([20, 10], 2)
    }
  }, [points, focusPoint])

  return <div ref={el} style={{ height }} className="w-full border border-line" role="region" aria-label="Map of approximate IP locations" />
}
