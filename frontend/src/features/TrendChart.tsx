import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'

export default function TrendChart({ trend, repositories }: { repositories?: { _id: string; name: string }[]; trend: { id?: string; repository?: string; date: string; high: number; critical: number }[] }) {
  const points = trend.map((point, i) => ({ ...point, label: point.id ? '#' + (i + 1) : point.date }))
  return <div className="chart"><ResponsiveContainer width="100%" height={240}><AreaChart data={points} margin={{ top: 10, left: -22, right: 12, bottom: 2 }}>
    <CartesianGrid stroke="var(--color-border)" vertical={false} strokeDasharray="4 4" />
    <XAxis dataKey="label" stroke="var(--color-muted)" axisLine={false} tickLine={false} tickMargin={11} fontSize={11} minTickGap={22} />
    <YAxis allowDecimals={false} stroke="var(--color-muted)" axisLine={false} tickLine={false} fontSize={11} />
    <Tooltip contentStyle={{ background: 'var(--surface)', borderColor: 'var(--color-border)' }} labelFormatter={(label) => {
      const point = points.find((item) => item.label === label)
      if (!point?.id) return label
      const name = repositories?.find((repo) => repo._id === point.repository)?.name
      return `${name || 'Scan'} / ${point.id.slice(-8)} / ${new Date(point.date).toLocaleString()}`
    }} />
    <Area dataKey="high" name="High" dot={{ r: 3 }} type="linear" stroke="#9680ef" strokeWidth={2.5} fill="#9680ef24" isAnimationActive={false} />
    <Area dataKey="critical" name="Critical" dot={{ r: 3 }} type="linear" stroke="#e07d68" strokeWidth={2} fill="#e07d6824" isAnimationActive={false} />
  </AreaChart></ResponsiveContainer></div>
}
