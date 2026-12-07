require 'sinatra'

post '/restore' do
  data = params[:data]
  object = Marshal.load(data)
  object.inspect
end
