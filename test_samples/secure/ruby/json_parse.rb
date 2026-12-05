require 'sinatra'
require 'json'

post '/state' do
  state = JSON.parse(request.body.read)
  JSON.generate(state)
end
